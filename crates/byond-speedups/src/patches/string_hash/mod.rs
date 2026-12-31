// SPDX-License-Identifier: MPL-2.0

//! Hash-table replacement for BYOND's unbalanced string BST on 516.1687 and
//! 516.1694 Linux.
//!
//! Stock BYOND stores interned strings in an unbalanced BST rooted at
//! `byond_strings[0]`, walking `strcmp` pointers on every `get_string_id`,
//! `string_find_id`, and `string_release`, and triggering a full table
//! `rebalance_strings` once any search hits 1001 steps.
//!
//! Behind `BYOND_SPEEDUPS_STRING_HASH` (`on` / `check` / `off`, default `on`):
//! - replaces the BST search inside `get_string_id` at `+0x42` (past
//!   `auxtools`'s entry mask) and records new allocations at `+0x2F7`;
//! - detours `string_find_id` (`+0x00`) to answer read-only lookups in O(1);
//! - intercepts `string_release` at `+0x36` (past `replay-recorder`'s entry
//!   detour and `RECORDER_CATALOG`'s mask) to remove freed strings by ID in
//!   O(1) and jump straight to slot/text cleanup at `+0xEC`;
//! - detours `rebuild_string_bst` (`+0x00`) so `.dmb` loads and `world.Reboot`
//!   skip the O(N^2) BST insertions (`+0x41 -> +0xA2`) and re-seed the hash
//!   table in one linear pass;
//! - skips `sort_string_indices` and `string_bst_build_balanced` inside
//!   `rebalance_strings` (`+0xA1: jz -> jmp`) while leaving `rebalance_strings`
//!   entry `+0x00` untouched for `byond-tracy`.
//!
//! All mutable index operations run under a `parking_lot::Mutex` because
//! `send_maps_client` worker threads can reach `string_release` via
//! `msg_append_client_value -> string_id_assign`.

mod install;

use crate::{
	GameThreadCell,
	byond::{NO_ID, on_game_thread, read},
	check::{MismatchLog, bump},
	code::Mode,
};
use hashbrown::HashTable;
pub use install::install;
use parking_lot::Mutex;
use std::{
	ffi::{CStr, c_char},
	mem,
	num::NonZeroU64,
	slice,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

/// Sentinel return codes from `hook_get_string_id_lookup_on` to its `StubPage`
/// dispatcher (real string IDs are bounded by `0x00FF_FFFF`).
pub(super) const LOOKUP_MISS_NONEMPTY: u32 = u32::MAX;
pub(super) const LOOKUP_MISS_EMPTY: u32 = u32::MAX - 1;

/// Linux 516.1687 / 516.1694 `BYOND_StringEntry` layout (32 bytes).
#[repr(C)]
pub(super) struct StringEntry {
	pub data: *const u8,
	pub this_id: u32,
	pub left: *mut StringEntry,
	pub right: *mut StringEntry,
	pub ref_count: u32,
	pub checksum: u32,
	pub len: u32,
	pub encoding: u8,
	pub is_proc_name: u8,
	pub _pad: [u8; 2],
}

const _: () = assert!(mem::size_of::<StringEntry>() == 32);

pub(super) type StringFindIdFn = unsafe extern "C" fn(*const c_char) -> u32;
pub(super) type RebuildStringBstFn = unsafe extern "C" fn();

pub(super) struct Globals {
	pub mode: Mode,
	pub byond_strings: usize,
	pub byond_strings_len: usize,
	pub string_rebuild_in_progress: usize,
}

#[derive(Clone, Copy)]
struct Slot {
	hash: u64,
	id: u32,
}

pub(super) struct StringIndex {
	table: HashTable<Slot>,
	/// Parallel to `byond_strings`: lets `string_release` remove in O(1)
	/// without re-hashing large strings or choking on broken strings whose
	/// bytes were corrupted in place.
	id_to_hash: Vec<Option<NonZeroU64>>,
	/// Cached `byond_strings[0]` pointer used to detect `world_free_tables` /
	/// reboot transitions if anything hits the index between teardown and
	/// `rebuild_string_bst`.
	sentinel: usize,
}

impl StringIndex {
	const fn new() -> Self {
		Self {
			table: HashTable::new(),
			id_to_hash: Vec::new(),
			sentinel: 0,
		}
	}

	fn clear(&mut self) {
		self.table.clear();
		self.id_to_hash.clear();
		self.sentinel = 0;
	}

	/// Resets or re-seeds the index whenever `byond_strings[0]` changes (e.g.
	/// `world_free_tables` cleared the table or a fresh `.dmb` table appeared).
	///
	/// # Safety
	/// `table` and `len` must reflect live `byond_strings` /
	/// `byond_strings_len`.
	unsafe fn sync_with_byond(
		&mut self,
		table: *const *const StringEntry,
		len: u32,
		rebuilding: bool,
	) {
		let current = if len > 0 && !table.is_null() {
			// SAFETY: `len > 0` guarantees slot 0 is in bounds.
			unsafe { *table as usize }
		} else {
			0
		};
		if current == self.sentinel {
			return;
		}
		if rebuilding || current == 0 {
			self.clear();
		} else {
			// SAFETY: caller guarantees `table[0..len]` is valid.
			unsafe { self.seed_from_table(table, len) };
		}
	}

	/// Populates the index in one pass over `table[0..len]`, keeping the lowest
	/// ID when duplicate texts exist (matching stock `rebuild_string_bst`).
	///
	/// # Safety
	/// `table` must point to `len` valid `StringEntry` pointers (or null
	/// slots).
	pub(super) unsafe fn seed_from_table(&mut self, table: *const *const StringEntry, len: u32) {
		self.clear();
		if table.is_null() || len == 0 {
			return;
		}
		// SAFETY: `len > 0` guarantees slot 0 is in bounds.
		self.sentinel = unsafe { *table as usize };
		self.table.reserve(len as usize, |s| s.hash);
		self.id_to_hash.resize(len as usize, None);

		for id in 0..len {
			// SAFETY: `id < len`.
			let entry = unsafe { *table.add(id as usize) };
			if entry.is_null() {
				continue;
			}
			let Some(bytes) = (unsafe { entry_bytes(entry) }) else {
				continue;
			};
			let hash = hash_bytes(bytes);
			let h = hash.get();
			let dup = self
				.table
				.find(h, |s| {
					s.hash == h && unsafe { entry_matches(table, len, s.id, bytes) }
				})
				.is_some();
			if dup {
				continue;
			}
			self.table
				.insert_unique(h, Slot { hash: h, id }, |s| s.hash);
			self.id_to_hash[id as usize] = Some(hash);
		}
	}

	/// Looks up `needle` among live entries, checking `table[slot.id]` before
	/// reading entry bytes so a freed slot is never dereferenced.
	///
	/// # Safety
	/// `table` must point to `len` valid `StringEntry` pointers (or null
	/// slots).
	unsafe fn find(
		&self,
		table: *const *const StringEntry,
		len: u32,
		needle: &[u8],
	) -> Option<u32> {
		if table.is_null() || len == 0 {
			return None;
		}
		// Empty string almost always lives at slot 0 (the BST root sentinel).
		if needle.is_empty() {
			// SAFETY: `len > 0`.
			let entry0 = unsafe { *table };
			if !entry0.is_null() {
				let data = unsafe { (*entry0).data };
				if !data.is_null() && unsafe { *data } == 0 {
					return Some(unsafe { (*entry0).this_id });
				}
			}
		}
		let hash = hash_bytes(needle).get();
		self.table
			.find(hash, |s| {
				s.hash == hash && unsafe { entry_matches(table, len, s.id, needle) }
			})
			.map(|s| s.id)
	}

	/// Inserts a freshly allocated `entry` at `id`, replacing any stale hash
	/// previously recorded for `id`.
	///
	/// # Safety
	/// `table[0..len]` and `entry` must be live readable BYOND string memory.
	unsafe fn insert_entry(
		&mut self,
		table: *const *const StringEntry,
		len: u32,
		id: u32,
		entry: *const StringEntry,
	) {
		if table.is_null() || entry.is_null() || id >= len {
			return;
		}
		if id == 0 {
			self.sentinel = entry as usize;
		}
		let Some(bytes) = (unsafe { entry_bytes(entry) }) else {
			return;
		};
		let hash = hash_bytes(bytes);
		let h = hash.get();

		let id_idx = id as usize;
		if self.id_to_hash.len() <= id_idx {
			self.id_to_hash.resize(id_idx + 1, None);
		}
		if let Some(old_hash) = self.id_to_hash[id_idx].take() {
			let old = old_hash.get();
			if let Ok(occ) = self.table.find_entry(old, |s| s.hash == old && s.id == id) {
				occ.remove();
			}
		}

		// Lowest ID wins if a duplicate entry is already live for the same
		// text.
		if self
			.table
			.find(h, |s| {
				s.hash == h && unsafe { entry_matches(table, len, s.id, bytes) }
			})
			.is_some()
		{
			return;
		}
		self.table
			.insert_unique(h, Slot { hash: h, id }, |s| s.hash);
		self.id_to_hash[id_idx] = Some(hash);
	}

	fn remove_by_id(&mut self, id: u32) -> bool {
		let Some(hash) = self.id_to_hash.get_mut(id as usize).and_then(Option::take) else {
			return false;
		};
		let h = hash.get();
		if let Ok(occ) = self.table.find_entry(h, |s| s.hash == h && s.id == id) {
			occ.remove();
			return true;
		}
		false
	}
}

/// Fast 64-bit byte-slice hash built out of 32-bit multiplies for i686,
/// filling both low bits (`h1`) and top 7 bits (`h2`) for `hashbrown`.
#[inline]
fn hash_bytes(bytes: &[u8]) -> NonZeroU64 {
	let len = bytes.len() as u32;
	let mut lo = 0x243F_6A88u32 ^ len.wrapping_mul(0x9E37_79B1);
	let mut hi = 0x85A3_08D3u32 ^ len.wrapping_mul(0x85EB_CA77);

	let (chunks, mut rem) = bytes.as_chunks::<8>();
	for chunk in chunks {
		let a = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
		let b = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
		lo = (lo ^ a).wrapping_mul(0x9E37_79B1) ^ b.wrapping_mul(0x85EB_CA6B);
		hi = (hi ^ b).wrapping_mul(0xC2B2_AE35) ^ a.wrapping_mul(0x27D4_EB2F);
	}

	if rem.len() >= 4 {
		let a = u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]);
		lo = (lo ^ a).wrapping_mul(0x9E37_79B1);
		hi = (hi.rotate_left(13) ^ a).wrapping_mul(0x85EB_CA77);
		rem = &rem[4..];
	}
	if !rem.is_empty() {
		let mut tail = 0u32;
		for (shift, &byte) in rem.iter().enumerate() {
			tail |= u32::from(byte) << (shift * 8);
		}
		lo = (lo ^ tail).wrapping_mul(0x9E37_79B1);
		hi = (hi.rotate_left(13) ^ tail).wrapping_mul(0x85EB_CA77);
	}

	lo ^= lo >> 16;
	lo = lo.wrapping_mul(0x85EB_CA6B);
	lo ^= lo >> 13;
	hi ^= hi >> 15;
	hi = hi.wrapping_mul(0xC2B2_AE35);
	hi ^= hi >> 16;
	let out_lo = lo ^ hi.rotate_left(11);
	let out_hi = hi ^ out_lo.rotate_left(17);
	let h = ((u64::from(out_hi) << 32) | u64::from(out_lo)) | 1;
	// SAFETY: bitwise OR with 1 guarantees non-zero.
	unsafe { NonZeroU64::new_unchecked(h) }
}

/// Borrows `entry`'s text bytes, using cached `entry.len` whenever populated
/// so non-empty strings skip `strlen`.
///
/// # Safety
/// `entry` must point to a live readable `StringEntry` whose `data`, if
/// non-null, is a valid NUL-terminated string.
#[inline]
unsafe fn entry_bytes<'a>(entry: *const StringEntry) -> Option<&'a [u8]> {
	let data = unsafe { (*entry).data };
	if data.is_null() {
		return None;
	}
	let cached_len = unsafe { (*entry).len } as usize;
	if cached_len != 0 {
		return Some(unsafe { slice::from_raw_parts(data, cached_len) });
	}
	// Cached len 0 is either the empty string or an entry whose length was not
	// computed yet.
	if unsafe { *data } == 0 {
		return Some(&[]);
	}
	Some(unsafe { CStr::from_ptr(data as *const c_char) }.to_bytes())
}

/// Confirms `id` is live in `table` and its bytes equal `needle`.
///
/// # Safety
/// `table` must point to `len` valid `StringEntry` pointers (or null slots).
#[inline]
unsafe fn entry_matches(
	table: *const *const StringEntry,
	len: u32,
	id: u32,
	needle: &[u8],
) -> bool {
	if id >= len {
		return false;
	}
	// Liveness check precedes any read through `entry`.
	let entry = unsafe { *table.add(id as usize) };
	if entry.is_null() {
		return false;
	}
	let data = unsafe { (*entry).data };
	if data.is_null() {
		return false;
	}
	let cached_len = unsafe { (*entry).len } as usize;
	if cached_len != 0 {
		if cached_len != needle.len() {
			return false;
		}
		return unsafe { slice::from_raw_parts(data, cached_len) } == needle;
	}
	if needle.is_empty() {
		return unsafe { *data } == 0;
	}
	unsafe { CStr::from_ptr(data as *const c_char) }.to_bytes() == needle
}

#[inline]
unsafe fn read_table(g: &Globals) -> (*const *const StringEntry, u32, bool) {
	// SAFETY: resolved BYOND globals verified at install time.
	unsafe {
		let table = read::<usize>(g.byond_strings) as *const *const StringEntry;
		let len = read::<u32>(g.byond_strings_len);
		let rebuilding = read::<u8>(g.string_rebuild_in_progress) != 0;
		(table, len, rebuilding)
	}
}

pub(super) static GLOBALS: OnceLock<Globals> = OnceLock::new();
pub(super) static STATE: Mutex<StringIndex> = Mutex::new(StringIndex::new());
pub(super) static ORIG_STRING_FIND_ID: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REBUILD_STRING_BST: AtomicUsize = AtomicUsize::new(0);

/// Game-thread expected answer stashed at `get_string_id + 0x42` in `Check`
/// mode and consumed at `+0xA4` (hit) or `+0x2F7` (miss insert).
static CHECK_PENDING: GameThreadCell<Option<Option<u32>>> = GameThreadCell::new(None);
static MISMATCH_LOG: MismatchLog = MismatchLog::new("string_hash");

pub(super) static MODE_TAG: AtomicUsize = AtomicUsize::new(0);
pub(super) static INSTALLED: AtomicUsize = AtomicUsize::new(0);
static HITS: AtomicU64 = AtomicU64::new(0);
static MISSES: AtomicU64 = AtomicU64::new(0);
static FIND_HITS: AtomicU64 = AtomicU64::new(0);
static FIND_MISSES: AtomicU64 = AtomicU64::new(0);
static FREES: AtomicU64 = AtomicU64::new(0);
static REBUILDS: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static MISMATCHED: AtomicU64 = AtomicU64::new(0);

/// True when `string_hash` is active in `Mode::On` and BYOND's string BST is
/// no longer maintained. `string_rebuild` skips itself when this is true.
pub fn replaces_tree() -> bool {
	INSTALLED.load(Relaxed) != 0 && MODE_TAG.load(Relaxed) == 1
}

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"string_hash_mode={mode_name} string_hash_installed={} string_hash_hits={} \
		 string_hash_misses={} string_hash_find_hits={} string_hash_find_misses={} \
		 string_hash_frees={} string_hash_rebuilds={} string_hash_checked={} \
		 string_hash_mismatched={}",
		INSTALLED.load(Relaxed),
		HITS.load(Relaxed),
		MISSES.load(Relaxed),
		FIND_HITS.load(Relaxed),
		FIND_MISSES.load(Relaxed),
		FREES.load(Relaxed),
		REBUILDS.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHED.load(Relaxed),
	)
}

/// Called from `get_string_id + 0x42` in `Mode::On`.
/// Returns a live string ID on hit, [`LOOKUP_MISS_NONEMPTY`] when the table is
/// non-empty and the string must be allocated, or [`LOOKUP_MISS_EMPTY`] when
/// `byond_strings_len == 0`.
pub(super) unsafe extern "C" fn hook_get_string_id_lookup_on(text: *const c_char) -> u32 {
	let g = GLOBALS.get().expect("string_hash globals initialized");
	let needle = if text.is_null() {
		&[][..]
	} else {
		// SAFETY: `get_string_id + 0x42` always passes a NUL-terminated C
		// string.
		unsafe { CStr::from_ptr(text) }.to_bytes()
	};
	let mut state = STATE.lock();
	let (table, len, rebuilding) = unsafe { read_table(g) };
	unsafe { state.sync_with_byond(table, len, rebuilding) };
	if len == 0 || table.is_null() {
		bump(&MISSES);
		return LOOKUP_MISS_EMPTY;
	}
	if let Some(id) = unsafe { state.find(table, len, needle) } {
		bump(&HITS);
		id
	} else {
		bump(&MISSES);
		LOOKUP_MISS_NONEMPTY
	}
}

/// Called from `get_string_id + 0x2F7` in `Mode::On` right after
/// `byond_strings[id] = entry`.
pub(super) unsafe extern "C" fn hook_get_string_id_insert_on(id: u32, entry: *const StringEntry) {
	let g = GLOBALS.get().expect("string_hash globals initialized");
	let mut state = STATE.lock();
	let (table, len, rebuilding) = unsafe { read_table(g) };
	if rebuilding {
		return;
	}
	unsafe { state.sync_with_byond(table, len, false) };
	unsafe { state.insert_entry(table, len, id, entry) };
}

/// Called from `get_string_id + 0x42` in `Mode::Check` before stock's BST walk.
pub(super) unsafe extern "C" fn hook_get_string_id_check_begin(text: *const c_char) {
	if !on_game_thread() {
		return;
	}
	let g = GLOBALS.get().expect("string_hash globals initialized");
	let needle = if text.is_null() {
		&[][..]
	} else {
		// SAFETY: `get_string_id + 0x42` always passes a NUL-terminated C
		// string.
		unsafe { CStr::from_ptr(text) }.to_bytes()
	};
	let expected = {
		let mut state = STATE.lock();
		let (table, len, rebuilding) = unsafe { read_table(g) };
		unsafe { state.sync_with_byond(table, len, rebuilding) };
		unsafe { state.find(table, len, needle) }
	};
	// SAFETY: checked `on_game_thread()` above; `get_string_id` does not
	// re-enter itself past `+0x42`.
	unsafe { *CHECK_PENDING.get_mut() = Some(expected) };
}

/// Called from `get_string_id + 0xA4` in `Mode::Check` when stock's BST hits.
pub(super) unsafe extern "C" fn hook_get_string_id_check_hit(
	actual_id: u32,
	entry: *const StringEntry,
) {
	if !on_game_thread() {
		return;
	}
	// SAFETY: game-thread only.
	let Some(expected) = (unsafe { CHECK_PENDING.get_mut().take() }) else {
		return;
	};
	bump(&CHECKED);
	bump(&HITS);
	if expected != Some(actual_id) {
		bump(&MISMATCHED);
		MISMATCH_LOG.log_once(|| {
			format!("get_string_id hit mismatch: expected {expected:?}, stock returned {actual_id}")
		});
		let g = GLOBALS.get().expect("string_hash globals initialized");
		let mut state = STATE.lock();
		let (table, len, _) = unsafe { read_table(g) };
		unsafe { state.insert_entry(table, len, actual_id, entry) };
	}
}

/// Called from `get_string_id + 0x2F7` in `Mode::Check` when stock allocates a
/// new string.
pub(super) unsafe extern "C" fn hook_get_string_id_check_insert(
	id: u32,
	entry: *const StringEntry,
) {
	if on_game_thread()
		&& let Some(expected) = unsafe { CHECK_PENDING.get_mut().take() }
	{
		bump(&CHECKED);
		bump(&MISSES);
		if expected.is_some() {
			bump(&MISMATCHED);
			MISMATCH_LOG.log_once(|| {
				format!("get_string_id miss mismatch: expected {expected:?}, stock allocated {id}")
			});
		}
	}
	let g = GLOBALS.get().expect("string_hash globals initialized");
	let mut state = STATE.lock();
	let (table, len, rebuilding) = unsafe { read_table(g) };
	if rebuilding {
		return;
	}
	unsafe { state.sync_with_byond(table, len, false) };
	unsafe { state.insert_entry(table, len, id, entry) };
}

/// Detour on `string_find_id(const char *) -> u32`.
pub(super) unsafe extern "C" fn hook_string_find_id(text: *const c_char) -> u32 {
	// Stock returns 0xFFFF for null or empty strings without consulting slot 0.
	if text.is_null() || unsafe { *text } == 0 {
		return NO_ID;
	}
	let g = GLOBALS.get().expect("string_hash globals initialized");
	// SAFETY: `text` is non-null, NUL-terminated.
	let needle = unsafe { CStr::from_ptr(text) }.to_bytes();

	let found = {
		let mut state = STATE.lock();
		let (table, len, rebuilding) = unsafe { read_table(g) };
		unsafe { state.sync_with_byond(table, len, rebuilding) };
		unsafe { state.find(table, len, needle) }
	};

	match g.mode {
		Mode::On => match found {
			Some(id) => {
				bump(&FIND_HITS);
				id
			}
			None => {
				bump(&FIND_MISSES);
				NO_ID
			}
		},
		Mode::Check => {
			// SAFETY: trampoline stored before detour enabled.
			let orig: StringFindIdFn = unsafe { mem::transmute(ORIG_STRING_FIND_ID.load(Relaxed)) };
			let actual = unsafe { orig(text) };
			let expected = found.unwrap_or(NO_ID);
			bump(&CHECKED);
			if actual == NO_ID {
				bump(&FIND_MISSES);
			} else {
				bump(&FIND_HITS);
			}
			if expected != actual {
				bump(&MISMATCHED);
				MISMATCH_LOG.log_once(|| {
					format!(
						"string_find_id mismatch: expected {expected:#x}, stock returned \
						 {actual:#x}"
					)
				});
			}
			actual
		}
		Mode::Off => unreachable!("string_hash installed in off mode"),
	}
}

/// Called from `string_release + 0x36` before BYOND clears `byond_strings[id]`
/// and frees `entry->data`.
pub(super) unsafe extern "C" fn hook_string_release(id: u32, entry: *const StringEntry) {
	let g = GLOBALS.get().expect("string_hash globals initialized");
	let mut state = STATE.lock();
	let (table, len, rebuilding) = unsafe { read_table(g) };
	unsafe { state.sync_with_byond(table, len, rebuilding) };
	if !table.is_null()
		&& id < len
		&& unsafe { *table.add(id as usize) } == entry
		&& state.remove_by_id(id)
	{
		bump(&FREES);
	}
}

/// Detour on `rebuild_string_bst()` (`.dmb` load and `world.Reboot`).
pub(super) unsafe extern "C" fn hook_rebuild_string_bst() {
	let g = GLOBALS.get().expect("string_hash globals initialized");
	// SAFETY: trampoline stored before detour enabled.
	let orig: RebuildStringBstFn = unsafe { mem::transmute(ORIG_REBUILD_STRING_BST.load(Relaxed)) };
	unsafe { orig() };
	let mut state = STATE.lock();
	let (table, len, _) = unsafe { read_table(g) };
	unsafe { state.seed_from_table(table, len) };
	bump(&REBUILDS);
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::ffi::CString;

	struct FakeStringTable {
		texts: Vec<CString>,
		entries: Vec<StringEntry>,
		table: Vec<*const StringEntry>,
	}

	impl FakeStringTable {
		fn new(strings: &[&str]) -> Self {
			let texts: Vec<CString> = strings
				.iter()
				.map(|s| CString::new(*s).expect("valid cstr"))
				.collect();
			let entries: Vec<StringEntry> = texts
				.iter()
				.enumerate()
				.map(|(id, cstr)| StringEntry {
					data: cstr.as_ptr() as *const u8,
					this_id: id as u32,
					left: std::ptr::null_mut(),
					right: std::ptr::null_mut(),
					ref_count: 1,
					checksum: 0,
					len: cstr.as_bytes().len() as u32,
					encoding: 0,
					is_proc_name: 0,
					_pad: [0, 0],
				})
				.collect();
			let table = entries.iter().map(|e| e as *const StringEntry).collect();
			Self {
				texts,
				entries,
				table,
			}
		}

		fn ptr(&self) -> *const *const StringEntry {
			self.table.as_ptr()
		}

		fn len(&self) -> u32 {
			self.table.len() as u32
		}

		fn free_slot(&mut self, id: usize) {
			self.table[id] = std::ptr::null();
			self.entries[id].data = std::ptr::null();
		}
	}

	#[test]
	fn seed_find_insert_and_lowest_id_wins_on_duplicates() {
		let f = FakeStringTable::new(&["", "alpha", "beta", "alpha", ""]);
		let mut idx = StringIndex::new();
		unsafe { idx.seed_from_table(f.ptr(), f.len()) };

		assert_eq!(unsafe { idx.find(f.ptr(), f.len(), b"") }, Some(0));
		assert_eq!(unsafe { idx.find(f.ptr(), f.len(), b"alpha") }, Some(1));
		assert_eq!(unsafe { idx.find(f.ptr(), f.len(), b"beta") }, Some(2));
		assert_eq!(unsafe { idx.find(f.ptr(), f.len(), b"missing") }, None);
		// Duplicate slots 3 and 4 must not own a hash entry.
		assert!(!idx.remove_by_id(3));
		assert!(!idx.remove_by_id(4));
		assert_eq!(unsafe { idx.find(f.ptr(), f.len(), b"alpha") }, Some(1));
	}

	#[test]
	fn remove_by_id_works_even_if_string_bytes_were_corrupted() {
		let mut f = FakeStringTable::new(&["", "hello", "world"]);
		let mut idx = StringIndex::new();
		unsafe { idx.seed_from_table(f.ptr(), f.len()) };

		// Corrupt slot 1's data pointer (simulating a broken string) before
		// removal: `id_to_hash` still unlinks it cleanly.
		f.entries[1].data = std::ptr::null();
		assert!(idx.remove_by_id(1));
		assert_eq!(unsafe { idx.find(f.ptr(), f.len(), b"hello") }, None);
		assert_eq!(unsafe { idx.find(f.ptr(), f.len(), b"world") }, Some(2));
	}

	#[test]
	fn dead_table_slot_is_never_dereferenced_on_lookup() {
		let mut f = FakeStringTable::new(&["", "ephemeral", "keeper"]);
		let mut idx = StringIndex::new();
		unsafe { idx.seed_from_table(f.ptr(), f.len()) };

		// Null out table[1] AND entry[1].data without calling remove_by_id.
		f.free_slot(1);
		assert_eq!(unsafe { idx.find(f.ptr(), f.len(), b"ephemeral") }, None);
		assert_eq!(unsafe { idx.find(f.ptr(), f.len(), b"keeper") }, Some(2));
	}

	#[test]
	fn sentinel_change_triggers_reboot_reseed() {
		let f1 = FakeStringTable::new(&["", "old_world_only"]);
		let f2 = FakeStringTable::new(&["", "new_world_only"]);
		let mut idx = StringIndex::new();
		unsafe { idx.sync_with_byond(f1.ptr(), f1.len(), false) };
		assert_eq!(
			unsafe { idx.find(f1.ptr(), f1.len(), b"old_world_only") },
			Some(1)
		);

		// Simulate world_free_tables (len=0) then new world table.
		unsafe { idx.sync_with_byond(std::ptr::null(), 0, false) };
		assert_eq!(idx.sentinel, 0);
		assert_eq!(idx.table.len(), 0);

		unsafe { idx.sync_with_byond(f2.ptr(), f2.len(), false) };
		assert_eq!(
			unsafe { idx.find(f2.ptr(), f2.len(), b"old_world_only") },
			None
		);
		assert_eq!(
			unsafe { idx.find(f2.ptr(), f2.len(), b"new_world_only") },
			Some(1)
		);
	}

	#[test]
	fn uncached_zero_length_nonempty_entry_still_matches() {
		let mut f = FakeStringTable::new(&["", "uncached_text"]);
		f.entries[1].len = 0;
		let mut idx = StringIndex::new();
		unsafe { idx.seed_from_table(f.ptr(), f.len()) };
		assert_eq!(
			unsafe { idx.find(f.ptr(), f.len(), b"uncached_text") },
			Some(1)
		);
		let _ = &f.texts;
	}

	#[test]
	fn hash_bytes_fills_both_halves_and_distinguishes_lengths() {
		let mut top_bits = 0u8;
		let mut hashes = std::collections::HashSet::new();
		for i in 0..256usize {
			let s = format!("zzspeedups_{i}");
			let h = hash_bytes(s.as_bytes()).get();
			assert!(hashes.insert(h));
			top_bits |= (h >> 57) as u8;
		}
		assert_eq!(top_bits, 0x7F, "top 7 bits (hashbrown h2) must vary");
		assert_ne!(hash_bytes(b""), hash_bytes(b"\0"));
		assert_ne!(hash_bytes(b"a"), hash_bytes(b"a\0"));
		assert_ne!(hash_bytes(b"abcd"), hash_bytes(b"abcde"));
	}
}
