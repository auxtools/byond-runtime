// Copyright (c) 2026, Greytide Worldwide
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice,
//    this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
// 3. Neither the name of the copyright holder nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! Ported from dmfast's `procshare` (Linux, 8.2.1).
//!
//! When a world loads, BYOND builds a proc name table for every type: the
//! sorted 12-byte entries `lookup_proc_id_in_name_map` searches, holding the
//! type's own proc and verb names merged with its parent's whole table. So each
//! table repeats every name its ancestors have. dmfast puts that at about
//! 460 MB on tgstation, of which the types' own names are about 2 MB.
//!
//! Here a table keeps only the entries its parents would not answer the same,
//! and the one lookup that reads a type's table (after
//! `get_type_proc_name_map`, in `resolve_proc_id_on_type_hierarchy`) walks up
//! the parents until a table has the name.
//!
//! It is exact because the stock merge gives a name the type only inherits a
//! copy of the parent's entry: the same shared proc id array (`CopyShared`),
//! count and flag. A table drops exactly the entries identical to what the walk
//! finds from its parent, so the walk answers with an identical entry. Stock
//! stops at the first table holding the name, flagged or not, and so does the
//! walk.
//!
//! Three moments need work:
//!
//! - **Install.** DM calls our init after the world has loaded, so every table
//!   is already built in full. Each one is shrunk in place, giving back the
//!   dropped entries' shares of their proc id arrays. dmfast patches before the
//!   world loads and never needs this.
//! - **A later load** (a reboot tears every table down and builds them again).
//!   The builder's merge of the parent's table gets a stand-in holding only the
//!   parent's answers for the names the type defines. The merge treats each
//!   name on its own (read on 1687), so this builds the stock entries for those
//!   names, `..()` links included, and nothing else. The builder's skip of an
//!   empty parent table is written out: an empty table no longer means there is
//!   nothing to inherit.
//! - **Teardown.** Each table freed bumps a counter, which makes every
//!   remembered answer stale.
//!
//! Lookups on the game thread remember their answer, misses included, in
//! 16,384 slots; other threads walk. `check` leaves BYOND's tables whole and
//! builds the shrunk ones as shadow copies beside them; every lookup answers
//! from BYOND's table and compares with the walk over the shadows.

use crate::{
	code::{
		CALL, Mode, StubPage, byond_module, expect_stock, live, mode, pin_library,
		pinned_branch_sites, point_call_at, rel32, rel32_target, require_checked_build, resolve,
		write_code,
	},
	proc_name_lookup::{Entry, NONE, answer, bump},
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use parking_lot::{Mutex, MutexGuard};
use rustc_hash::FxHashMap;
use std::{
	arch::naked_asm,
	cell::UnsafeCell,
	io::Write,
	mem, ptr, slice,
	sync::{
		OnceLock,
		atomic::{
			AtomicBool, AtomicU32, AtomicU64, AtomicUsize,
			Ordering::{Relaxed, SeqCst},
		},
	},
};

/// A type's record: its parent's type id at +4, or 0xFFFF for none.
const TYPE_SIZE: usize = 0x94;
const TYPE_PARENT: usize = 4;

/// In the builder: the type count, the types and the tables, each a global's
/// address; the `je` that skips an empty parent table; the merge call.
const BUILDER_GLOBALS: [usize; 3] = [0x0D, 0x24, 0x30];
const SKIP_EMPTY: usize = 0x151;
const SKIP_EMPTY_STOCK: [u8; 2] = [0x74, 0xC5];
const MERGE_CALL: usize = 0x155;
/// In the getter: the type count and the tables.
const GETTER_GLOBALS: [usize; 2] = [0x08, 0x0F];
/// From the getter's one call to the lookup call that follows it.
const GETTER_TO_LOOKUP: usize = 0x10;
/// In the teardown's loop over types: the types, the tables and the type count;
/// the `FreeShared` call; and `lea ebp,[eax+edi*8] ; cmp word [ebp+4],0`
/// (`eax` the tables, `edi` the type id), which becomes a call to a stub doing
/// the same plus the counter bump.
const TEARDOWN_GLOBALS: [usize; 3] = [0x0B, 0x16, 0x8C];
const FREE_SHARED_CALL: usize = 0x45;
const TEARDOWN_SITE: usize = 0x1D;
const TEARDOWN_STOCK: [u8; 8] = [0x8D, 0x2C, 0xF8, 0x66, 0x83, 0x7D, 0x04, 0x00];

const SLOT_BITS: u32 = 14;

/// A type's proc name table: 8 bytes per type id in `type_proc_name_maps`.
#[repr(C)]
struct Table {
	entries: *mut Entry,
	count: u16,
	built: u8,
}

const _: () = assert!(size_of::<Table>() == 8);

impl Table {
	/// # Safety
	/// A live table.
	unsafe fn entries(&self) -> &[Entry] {
		// an empty table can have no array at all
		if self.count == 0 {
			return &[];
		}
		// SAFETY: `count` entries at `entries` (caller).
		unsafe { slice::from_raw_parts(self.entries, usize::from(self.count)) }
	}
}

fn find(entries: &[Entry], name: u32) -> Option<&Entry> {
	entries
		.binary_search_by_key(&name, |entry| entry.name)
		.ok()
		.map(|index| &entries[index])
}

/// Two entries for one name answer the same.
fn same(a: &Entry, b: &Entry) -> bool {
	(a.overrides, a.override_count, a.flag) == (b.overrides, b.override_count, b.flag)
}

/// BYOND's types as the walk sees them: each one's table and parent.
#[derive(Clone, Copy)]
struct Types {
	tables: *mut Table,
	records: *const u8,
	count: usize,
}

impl Types {
	/// # Safety
	/// The globals' addresses are BYOND's.
	unsafe fn now() -> Self {
		let globals = GLOBALS.get().expect("procshare installed");
		// SAFETY: BYOND's globals (caller).
		unsafe {
			Self {
				tables: read::<usize>(globals.tables) as *mut Table,
				records: read::<usize>(globals.types) as *const u8,
				count: read::<usize>(globals.count),
			}
		}
	}

	/// # Safety
	/// Live tables.
	unsafe fn table(self, ty: usize) -> Option<&'static Table> {
		// SAFETY: within the count (caller: live).
		(ty < self.count).then(|| unsafe { &*self.tables.add(ty) })
	}

	/// # Safety
	/// `ty` is a type.
	unsafe fn parent(self, ty: usize) -> usize {
		// SAFETY: a type's record (caller).
		unsafe { read::<u32>(self.records as usize + ty * TYPE_SIZE + TYPE_PARENT) as usize }
	}

	/// The type whose table is at `table`.
	fn type_of(self, table: *const Table) -> usize {
		(table as usize - self.tables as usize) / size_of::<Table>()
	}
}

/// The entry for `name` in type `ty`'s entries or, failing that, the nearest
/// ancestor's that has one. `entries_of` says what a type holds.
///
/// # Safety
/// Live tables, and entries `entries_of` keeps alive.
unsafe fn walk<'a>(
	types: Types,
	mut ty: usize,
	name: u32,
	entries_of: impl Fn(usize, &'static Table) -> &'a [Entry],
) -> Option<&'a Entry> {
	// SAFETY: live tables (caller).
	while let Some(table) = unsafe { types.table(ty) } {
		if let Some(entry) = find(entries_of(ty, table), name) {
			return Some(entry);
		}
		// SAFETY: `ty` is a type.
		ty = unsafe { types.parent(ty) };
	}
	None
}

fn byond_entries(_: usize, table: &'static Table) -> &'static [Entry] {
	// SAFETY: a live table, which every caller of `walk` promises.
	unsafe { table.entries() }
}

/// Splits `entries` (a table of type `ty`, sorted) into those a walk from its
/// parent would not answer the same, and those it would.
///
/// # Safety
/// As [`walk`].
unsafe fn split_own<'a>(
	types: Types,
	ty: usize,
	entries: &[Entry],
	entries_of: impl Fn(usize, &'static Table) -> &'a [Entry] + Copy,
) -> (Vec<Entry>, Vec<Entry>) {
	// SAFETY: as the caller's.
	let parent = unsafe { types.parent(ty) };
	entries.iter().partition(|entry| {
		// SAFETY: as the caller's.
		unsafe { walk(types, parent, entry.name, entries_of) }
			.is_none_or(|inherited| !same(entry, inherited))
	})
}

/// What the parent's whole table would hold for each of `own`'s names: the
/// stand-in the builder's merge gets.
///
/// # Safety
/// As [`walk`].
unsafe fn stand_in(types: Types, parent: usize, own: &[Entry]) -> Vec<Entry> {
	own.iter()
		// SAFETY: as the caller's.
		.filter_map(|entry| unsafe { walk(types, parent, entry.name, byond_entries) }.copied())
		.collect()
}

/// Addresses of BYOND's globals.
struct Globals {
	tables: usize,
	types: usize,
	count: usize,
}

static GLOBALS: OnceLock<Globals> = OnceLock::new();
static CHECK: AtomicBool = AtomicBool::new(false);
static INSTALLED: AtomicBool = AtomicBool::new(false);
/// `pthread_self`, not `gettid`, which is a system call on every lookup.
static GAME_THREAD: AtomicUsize = AtomicUsize::new(0);
/// The lookup call moved to [`lookup`], which `proc_name_lookup` leaves alone.
static LOOKUP_SITE: AtomicUsize = AtomicUsize::new(0);
static STOCK_LOOKUP: AtomicUsize = AtomicUsize::new(0);
static MERGE: AtomicUsize = AtomicUsize::new(0);
/// Bumped by the teardown stub once per table freed.
static LOAD: AtomicU32 = AtomicU32::new(0);
static REPORTED: AtomicBool = AtomicBool::new(false);

static DROPPED: AtomicU64 = AtomicU64::new(0);
static MERGES: AtomicU64 = AtomicU64::new(0);
static REMEMBERED: AtomicU64 = AtomicU64::new(0);
static WALKED: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static MISMATCHED: AtomicU64 = AtomicU64::new(0);

type StockLookup = unsafe extern "C" fn(usize, u32, u32, u32) -> u32;
type FreeShared = unsafe extern "C" fn(*const u32);

/// # Safety
/// `address` holds a `T`.
unsafe fn read<T: Copy>(address: usize) -> T {
	// SAFETY: as the caller promises.
	unsafe { ptr::read_unaligned(address as *const T) }
}

fn this_thread() -> usize {
	// SAFETY: pthread_self has no preconditions.
	unsafe { libc::pthread_self() as usize }
}

fn on_game_thread() -> bool {
	this_thread() == GAME_THREAD.load(Relaxed)
}

/// A remembered walk: from the table at `table`, `name` was `entry` (null for
/// none) during load `load`.
#[derive(Clone, Copy)]
struct Slot {
	table: usize,
	name: u32,
	load: u32,
	entry: *const Entry,
}

struct Slots(UnsafeCell<[Slot; 1 << SLOT_BITS]>);

// SAFETY: only the game thread touches the slots.
unsafe impl Sync for Slots {}

static SLOTS: Slots = Slots(UnsafeCell::new(
	[Slot {
		table: 0,
		name: 0,
		load: 0,
		entry: ptr::null(),
	}; 1 << SLOT_BITS],
));

/// The walk's answer for `name` from the table at `map`, remembered.
///
/// # Safety
/// The game thread, with built tables.
unsafe fn remembered(types: Types, map: usize, name: u32) -> Option<&'static Entry> {
	let load = LOAD.load(Relaxed);
	let hash = (map as u32 ^ name.wrapping_mul(0x9E37_79B9)).wrapping_mul(0x85EB_CA6B);
	// SAFETY: the game thread is the slots' only user (caller).
	let slot = unsafe { &mut (*SLOTS.0.get())[(hash >> (32 - SLOT_BITS)) as usize] };
	if (slot.table, slot.name, slot.load) == (map, name, load) {
		bump(&REMEMBERED);
		// SAFETY: remembered during this load, whose tables are still live.
		return unsafe { slot.entry.as_ref() };
	}
	bump(&WALKED);
	// SAFETY: built tables (caller).
	let entry = unsafe {
		walk(
			types,
			types.type_of(map as *const Table),
			name,
			byond_entries,
		)
	};
	*slot = Slot {
		table: map,
		name,
		load,
		entry: entry.map_or(ptr::null(), ptr::from_ref),
	};
	entry
}

/// Check mode's shrunk tables, by type id, for the load they were built in.
/// A type with none is answered from BYOND's table: a root, whose table is all
/// its own names, or one not built yet.
struct Shadows {
	load: u32,
	tables: FxHashMap<usize, Vec<Entry>>,
}

// SAFETY: the entries point at BYOND's proc id arrays, plain memory any thread
// can read, and the shadows are only reached through their lock.
unsafe impl Send for Shadows {}

static SHADOWS: Mutex<Option<Shadows>> = Mutex::new(None);

/// The shadows, emptied first if a teardown has started since they were built:
/// they share BYOND's proc id arrays, which it is freeing.
fn shadows() -> MutexGuard<'static, Option<Shadows>> {
	let load = LOAD.load(Relaxed);
	let mut guard = SHADOWS.lock();
	if guard.as_ref().is_none_or(|shadows| shadows.load != load) {
		*guard = Some(Shadows {
			load,
			tables: FxHashMap::default(),
		});
	}
	guard
}

/// The answer from the walk over the shadows.
///
/// # Safety
/// The table at `map` is built, and so are its parents'.
unsafe fn shadow_answer(types: Types, map: usize, name: u32, depth: u32, flag: u32) -> u32 {
	let guard = shadows();
	let tables = &guard.as_ref().expect("filled by shadows()").tables;
	// SAFETY: built tables (caller); the shadows' arrays are BYOND's, live
	// until the next teardown, which empties them first.
	unsafe {
		walk(
			types,
			types.type_of(map as *const Table),
			name,
			|ty, table| {
				tables
					.get(&ty)
					.map_or_else(|| table.entries(), Vec::as_slice)
			},
		)
		.map_or(NONE, |entry| answer(entry, depth, flag))
	}
}

/// Stands in for BYOND's lookup where it reads a type's table: `cdecl (map,
/// name, depth, flag) -> proc id or 0xFFFF`. What an entry answers is BYOND's
/// own logic.
///
/// # Safety
/// `map` is a type's live table (BYOND passes it).
unsafe extern "C" fn lookup(map: usize, name: u32, depth: u32, flag: u32) -> u32 {
	// SAFETY: a type's live table (caller); a built one's parents are built.
	unsafe {
		let types = Types::now();
		let table = &*(map as *const Table);
		if CHECK.load(Relaxed) {
			let stock = mem::transmute::<usize, StockLookup>(STOCK_LOOKUP.load(Relaxed))(
				map, name, depth, flag,
			);
			if table.built != 0 && on_game_thread() {
				compare(
					stock,
					shadow_answer(types, map, name, depth, flag),
					name,
					depth,
					flag,
				);
			}
			return stock;
		}
		let entry = if table.built == 0 {
			// still being built, and stock reads only it too
			find(table.entries(), name)
		} else if on_game_thread() {
			remembered(types, map, name)
		} else {
			walk(types, types.type_of(table), name, byond_entries)
		};
		entry.map_or(NONE, |entry| answer(entry, depth, flag))
	}
}

fn compare(stock: u32, ours: u32, name: u32, depth: u32, flag: u32) {
	bump(&CHECKED);
	if ours == stock {
		return;
	}
	bump(&MISMATCHED);
	if !REPORTED.swap(true, SeqCst) {
		let _ = writeln!(
			std::io::stderr(),
			"byond-speedups: procshare mismatch: name {name:#x} depth {depth} flag {flag}: ours \
			 {ours:#x}, BYOND {stock:#x}"
		);
	}
}

/// Replaces the builder's merge of the parent's table `src` into `dst`, which
/// holds the type's own names so far.
///
/// # Safety
/// BYOND passes the table being built and its parent's, which is built, as are
/// its parents'.
unsafe extern "C" fn merge(dst: *mut Table, src: *const Table) {
	bump(&MERGES);
	let merge = MERGE.load(Relaxed);
	// SAFETY: as the caller's; BYOND's merge with its own kind of arguments.
	unsafe {
		let types = Types::now();
		if CHECK.load(Relaxed) {
			// the builder's own skip, which install wrote out
			if (*src).count != 0 {
				call_merge(merge, dst, src);
			}
			let ty = types.type_of(dst);
			let mut guard = shadows();
			let tables = &mut guard.as_mut().expect("filled by shadows()").tables;
			let (own, _) = split_own(types, ty, (*dst).entries(), |ty, table| {
				tables
					.get(&ty)
					.map_or_else(|| table.entries(), Vec::as_slice)
			});
			tables.insert(ty, own);
			return;
		}
		let mut answers = stand_in(types, types.type_of(src), (*dst).entries());
		// merging nothing does nothing, which is what the builder's skip is for
		if answers.is_empty() {
			return;
		}
		let stand_in = Table {
			entries: answers.as_mut_ptr(),
			count: answers.len() as u16,
			built: 1,
		};
		call_merge(merge, dst, &stand_in);
	}
}

/// Calls BYOND's merge (`eax` the table built, `edx` the one merged in) on a
/// 16-byte aligned stack.
///
/// # Safety
/// `merge` is BYOND's merge, with its arguments.
#[unsafe(naked)]
unsafe extern "C" fn call_merge(merge: usize, dst: *mut Table, src: *const Table) {
	naked_asm!(
		"push esi",
		"mov esi, esp",
		"mov ecx, [esi + 8]",
		"mov eax, [esi + 12]",
		"mov edx, [esi + 16]",
		"and esp, -16",
		"call ecx",
		"mov esp, esi",
		"pop esi",
		"ret",
	)
}

/// The builder's merge call lands here (`eax` the table built, `edx` the
/// parent's): [`merge`] on a 16-byte aligned stack. Clobbers what the stock
/// merge may: `eax`, `ecx`, `edx` and the flags.
///
/// # Safety
/// Only called from the builder's merge call.
#[unsafe(naked)]
unsafe extern "C" fn merge_stub() {
	naked_asm!(
		"push esi",
		"mov esi, esp",
		"and esp, -16",
		"sub esp, 8",
		"push edx",
		"push eax",
		"call {merge}",
		"mov esp, esi",
		"pop esi",
		"ret",
		merge = sym merge,
	)
}

/// Shrinks type `ty`'s table to its own entries, giving back the dropped
/// entries' shares of their proc id arrays. Returns how many it dropped.
///
/// # Safety
/// Built tables, `table` type `ty`'s, and `free_shared` BYOND's `FreeShared`.
unsafe fn shrink(types: Types, ty: usize, table: &mut Table, free_shared: FreeShared) -> usize {
	// SAFETY: as the caller's.
	let (own, inherited) = unsafe { split_own(types, ty, table.entries(), byond_entries) };
	if inherited.is_empty() {
		return 0;
	}
	// SAFETY: every entry holds one share of its array (the teardown gives back
	// one per entry), and an inherited one's parent holds another, so none of
	// these frees an array. The entry array is a libc block: BYOND grows it
	// with `realloc` and frees it with `free`.
	unsafe {
		for entry in &inherited {
			free_shared(entry.overrides);
		}
		ptr::copy_nonoverlapping(own.as_ptr(), table.entries, own.len());
		table.count = own.len() as u16;
		if own.is_empty() {
			libc::free(table.entries.cast());
			table.entries = ptr::null_mut();
		} else {
			let shrunk = libc::realloc(table.entries.cast(), own.len() * size_of::<Entry>());
			// a failed shrink leaves the old block, which still holds them
			if !shrunk.is_null() {
				table.entries = shrunk.cast();
			}
		}
	}
	inherited.len()
}

/// The 4-byte operand at `address` in BYOND's live code.
fn operand(address: usize) -> usize {
	let bytes = live(address, 4);
	u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize
}

/// `BYOND_SPEEDUPS_PROCSHARE`.
pub fn install() -> Result<(), String> {
	const PATCH: &str = "procshare";
	let mode = mode("BYOND_SPEEDUPS_PROCSHARE")?;
	if mode == Mode::Off {
		return Ok(());
	}
	let (module, build) = byond_module()?;
	require_checked_build(build, PATCH)?;
	let builder = resolve(&module, build, SPEEDUPS_CATALOG, "build_type_proc_name_map")?;
	let getter = resolve(&module, build, SPEEDUPS_CATALOG, "get_type_proc_name_map")?;
	let teardown = resolve(
		&module,
		build,
		SPEEDUPS_CATALOG,
		"world_free_tables_type_loop",
	)?;
	let stock = resolve(
		&module,
		build,
		SPEEDUPS_CATALOG,
		"lookup_proc_id_in_name_map",
	)?;

	let [count, types, tables] = BUILDER_GLOBALS.map(|offset| operand(builder + offset));
	if GETTER_GLOBALS.map(|offset| operand(getter + offset)) != [count, tables]
		|| TEARDOWN_GLOBALS.map(|offset| operand(teardown + offset)) != [types, tables, count]
	{
		return Err(format!(
			"{PATCH}: the builder, getter and teardown do not use the same tables"
		));
	}
	let site = pinned_branch_sites(&module, CALL, getter, 1, "procshare's table getter")?[0]
		+ GETTER_TO_LOOKUP;
	if live(site, 1)[0] != CALL || rel32_target(site) != stock {
		return Err(format!(
			"{PATCH}: the lookup call at {site:#x} after the table getter is not BYOND's stock \
			 code (already patched by something else?)"
		));
	}
	expect_stock(
		builder + SKIP_EMPTY,
		&SKIP_EMPTY_STOCK,
		"procshare's empty table skip",
	)?;
	expect_stock(builder + MERGE_CALL, &[CALL], "procshare's merge call")?;
	expect_stock(
		teardown + TEARDOWN_SITE,
		&TEARDOWN_STOCK,
		"procshare's teardown site",
	)?;
	pin_library()?;

	let _ = GLOBALS.set(Globals {
		tables,
		types,
		count,
	});
	GAME_THREAD.store(this_thread(), Relaxed);
	STOCK_LOOKUP.store(stock, Relaxed);
	MERGE.store(rel32_target(builder + MERGE_CALL), Relaxed);
	CHECK.store(mode == Mode::Check, Relaxed);

	let mut page = StubPage::new()?;
	let stub = page.push_code(&[
		&TEARDOWN_STOCK[..3],
		// lock inc dword [LOAD]
		&[0xF0, 0xFF, 0x05],
		&(LOAD.as_ptr() as u32).to_le_bytes(),
		&TEARDOWN_STOCK[3..],
		&[0xC3],
	]);
	page.finish()?;

	// The lookup moves before any table shrinks: it answers whole and shrunk
	// tables alike, so every state in between is right.
	point_call_at(site, lookup as *const () as usize)?;
	LOOKUP_SITE.store(site, Relaxed);
	// SAFETY: every table is built (the world has loaded), and nothing else
	// runs BYOND code while DM waits on this init.
	unsafe {
		let free_shared: FreeShared = mem::transmute(rel32_target(teardown + FREE_SHARED_CALL));
		let types = Types::now();
		let mut shadow_tables = FxHashMap::default();
		for ty in 0..types.count {
			let table = &mut *types.tables.add(ty);
			if table.built == 0 || types.parent(ty) >= types.count {
				continue;
			}
			if mode == Mode::Check {
				let (own, inherited) = split_own(types, ty, table.entries(), byond_entries);
				DROPPED.fetch_add(inherited.len() as u64, Relaxed);
				shadow_tables.insert(ty, own);
			} else {
				DROPPED.fetch_add(shrink(types, ty, table, free_shared) as u64, Relaxed);
			}
		}
		if mode == Mode::Check {
			shadows().as_mut().expect("filled by shadows()").tables = shadow_tables;
		}
	}
	write_code(builder + SKIP_EMPTY, &[0x66, 0x90])?;
	point_call_at(builder + MERGE_CALL, merge_stub as *const () as usize)?;
	let mut call = [CALL, 0, 0, 0, 0, 0x90, 0x90, 0x90];
	call[1..5].copy_from_slice(&rel32(teardown + TEARDOWN_SITE, stub));
	write_code(teardown + TEARDOWN_SITE, &call)?;
	INSTALLED.store(true, Relaxed);
	Ok(())
}

/// The lookup call procshare moved, once it has.
pub fn lookup_site() -> Option<usize> {
	Some(LOOKUP_SITE.load(Relaxed)).filter(|&site| site != 0)
}

/// Entries in BYOND's type tables now. Reads every table, so stats only.
fn entries_now() -> usize {
	if !INSTALLED.load(Relaxed) {
		return 0;
	}
	// SAFETY: installed, so the globals are BYOND's; called from DM on the game
	// thread, which is the only one that writes the tables.
	unsafe {
		let types = Types::now();
		(0..types.count)
			.map(|ty| usize::from((*types.tables.add(ty)).count))
			.sum()
	}
}

pub fn summary() -> String {
	format!(
		"procshare={} procshare_dropped={} procshare_entries={} procshare_merges={} \
		 procshare_remembered={} procshare_walked={} procshare_frees={} procshare_checked={} \
		 procshare_mismatched={}",
		u8::from(INSTALLED.load(Relaxed)),
		DROPPED.load(Relaxed),
		entries_now(),
		MERGES.load(Relaxed),
		REMEMBERED.load(Relaxed),
		WALKED.load(Relaxed),
		LOAD.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHED.load(Relaxed)
	)
}

#[cfg(test)]
mod tests {
	use super::{
		Entry, TYPE_PARENT, TYPE_SIZE, Table, Types, byond_entries, find, same, shrink, stand_in,
		walk,
	};
	use crate::proc_name_lookup::{NONE, answer};
	use std::{
		ptr,
		sync::atomic::{AtomicUsize, Ordering::Relaxed},
	};

	const NO_PARENT: u32 = 0xFFFF;

	/// A name a type defines: the name, its own proc ids and its flag.
	type Own = (u32, &'static [u32], u8);

	/// Per type: its parent and own names. Type 1 defines nothing, so its
	/// children inherit through an empty table; type 4 overrides a flagged name
	/// without the flag.
	const TREE: [(u32, &[Own]); 6] = [
		(NO_PARENT, &[
			(10, &[100], 0),
			(20, &[200], 1),
			(70, &[700, 701], 0),
		]),
		(0, &[]),
		(1, &[(10, &[102], 0), (40, &[402], 0)]),
		(2, &[(50, &[503], 0)]),
		(0, &[(20, &[204], 0), (60, &[604], 1)]),
		(3, &[(10, &[105], 0), (70, &[705], 0)]),
	];
	const NAMES: [u32; 9] = [5, 10, 20, 40, 50, 60, 70, 80, 0xFFFF_FFFF];

	static RELEASED: AtomicUsize = AtomicUsize::new(0);

	unsafe extern "C" fn release(_: *const u32) {
		RELEASED.fetch_add(1, Relaxed);
	}

	/// Keeps every proc id array alive for the test.
	struct Arrays(Vec<Vec<u32>>);

	impl Arrays {
		fn add(&mut self, ids: Vec<u32>) -> *const u32 {
			self.0.push(ids);
			self.0.last().expect("just pushed").as_ptr()
		}
	}

	/// BYOND's merge, as read on 1687: a name both have gets a new array of the
	/// type's ids then the parent's, an inherited one a copy of the parent's
	/// entry (same array), and parent entries with no procs are skipped.
	fn merged(own: &[Entry], parent: &[Entry], arrays: &mut Arrays) -> Vec<Entry> {
		let mut out: Vec<Entry> = own
			.iter()
			.map(
				|entry| match find(parent, entry.name).filter(|p| p.override_count != 0) {
					Some(p) => {
						// SAFETY: the arrays are alive in `arrays`.
						let ids: Vec<u32> = unsafe {
							std::slice::from_raw_parts(entry.overrides, entry.override_count.into())
								.iter()
								.chain(std::slice::from_raw_parts(
									p.overrides,
									p.override_count.into(),
								))
								.copied()
								.collect()
						};
						let count = ids.len() as u16;
						Entry {
							overrides: arrays.add(ids),
							override_count: count,
							..*entry
						}
					}
					None => *entry,
				},
			)
			.collect();
		out.extend(
			parent
				.iter()
				.filter(|p| p.override_count != 0 && find(own, p.name).is_none()),
		);
		out.sort_by_key(|entry| entry.name);
		out
	}

	/// The tree's tables as stock builds them, each array a libc block like
	/// BYOND's, and the type records holding the parents.
	fn stock_tables(arrays: &mut Arrays) -> (Vec<Vec<Entry>>, Vec<Table>, Vec<u8>) {
		let mut full: Vec<Vec<Entry>> = Vec::new();
		for (parent, own) in TREE {
			let own: Vec<Entry> = own
				.iter()
				.map(|&(name, ids, flag)| Entry {
					name,
					overrides: arrays.add(ids.to_vec()),
					override_count: ids.len() as u16,
					flag,
				})
				.collect();
			let table = match full.get(parent as usize) {
				Some(parent) => merged(&own, parent, arrays),
				None => own,
			};
			full.push(table);
		}
		let tables = full
			.iter()
			.map(|entries| {
				// SAFETY: a fresh block for a copy of the entries.
				let block = unsafe {
					let block =
						libc::malloc(entries.len().max(1) * size_of::<Entry>()).cast::<Entry>();
					ptr::copy_nonoverlapping(entries.as_ptr(), block, entries.len());
					block
				};
				Table {
					entries: block,
					count: entries.len() as u16,
					built: 1,
				}
			})
			.collect();
		let mut records = vec![0u8; TREE.len() * TYPE_SIZE];
		for (ty, (parent, _)) in TREE.iter().enumerate() {
			let at = ty * TYPE_SIZE + TYPE_PARENT;
			records[at..at + 4].copy_from_slice(&parent.to_le_bytes());
		}
		(full, tables, records)
	}

	fn answers(entry: Option<&Entry>) -> Vec<u32> {
		[0, 1, 2, 3, 256]
			.into_iter()
			.flat_map(|depth| [0, 1, 256].map(|flag| (depth, flag)))
			// SAFETY: the arrays are alive for the test.
			.map(|(depth, flag)| entry.map_or(NONE, |entry| unsafe { answer(entry, depth, flag) }))
			.collect()
	}

	#[test]
	fn shrunk_tables_answer_as_stock_and_rebuild_the_same() {
		let mut arrays = Arrays(Vec::new());
		let (full, mut tables, records) = stock_tables(&mut arrays);
		let types = Types {
			tables: tables.as_mut_ptr(),
			records: records.as_ptr(),
			count: tables.len(),
		};
		let inherited: usize = TREE
			.iter()
			.zip(&full)
			.map(|((_, own), entries)| entries.len() - own.len())
			.sum();
		let mut dropped = 0;
		for (ty, table) in tables.iter_mut().enumerate() {
			// SAFETY: the fake tables, whose arrays are libc blocks.
			dropped += unsafe { shrink(types, ty, table, release) };
		}
		assert!(inherited > 0);
		assert_eq!(dropped, inherited);
		assert_eq!(RELEASED.load(Relaxed), inherited);
		for (ty, (_, own)) in TREE.iter().enumerate() {
			assert_eq!(
				tables[ty].count as usize,
				own.len(),
				"type {ty} kept more than its own"
			);
		}

		for (ty, stock) in full.iter().enumerate() {
			for name in NAMES {
				// SAFETY: the fake tables.
				let ours = unsafe { walk(types, ty, name, byond_entries) };
				assert_eq!(
					answers(ours),
					answers(find(stock, name)),
					"type {ty} name {name}"
				);
			}
		}

		// What a later load's merge gets from the shrunk parents is what the
		// stock parent table holds for the type's own names.
		for (ty, (parent, own)) in TREE.iter().enumerate() {
			let Some(stock_parent) = full.get(*parent as usize) else {
				continue;
			};
			let own: Vec<Entry> = full[ty]
				.iter()
				.filter(|entry| own.iter().any(|&(name, ..)| name == entry.name))
				.copied()
				.collect();
			// SAFETY: the fake tables.
			let got = unsafe { stand_in(types, *parent as usize, &own) };
			let want: Vec<&Entry> = own
				.iter()
				.filter_map(|e| find(stock_parent, e.name))
				.collect();
			assert_eq!(got.len(), want.len(), "type {ty}");
			assert!(
				got.iter()
					.zip(want)
					.all(|(a, b)| a.name == b.name && same(a, b))
			);
		}

		for table in &tables {
			// SAFETY: libc blocks from `stock_tables` and `shrink`.
			unsafe { libc::free(table.entries.cast()) };
		}
	}
}
