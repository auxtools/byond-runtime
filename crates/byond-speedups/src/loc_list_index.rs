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

//! Ported from dmfast's `locidx` (Linux, 8.2.1), covering six scans where
//! dmfast covers four.
//!
//! `view()`, `range()` and their `o` forms build their result in a vector of
//! values, appending through `add_to_loc_list`
//! (`cdecl (Value v, Value **data, u32 *capacity, u32 *count)`).
//! Before most appends an inlined loop scans the whole vector for the value,
//! so building a list of N things costs N squared.
//! This keeps a hash set of the one vector the game thread is building, and
//! answers the scans of a vector of 256 or more values from it.
//! The hearers and viewers builders have one scan each, for areas, behind a
//! filter every caller sets to 1, so they never run and stay stock.
//!
//! The set knows its vector by `&data` (the stack slot holding the data
//! pointer), `&count`, and the data pointer and count it last saw.
//! Every append through that `&data` checks the vector is still the one the
//! set saw, then adds the new value, or lets the vector go.
//! The data pointer alone is not enough: an untracked vector can grow by
//! `realloc` into the block the tracked one left, with the same count.
//! What this cannot see is a vector at the same slot, block and count filled
//! by something other than `add_to_loc_list`; check mode would show it.
//!
//! Each scan's `jmp short` into its loop becomes a jump to a stub that sends
//! vectors under 256 values to BYOND's own loop, and the rest to [`scan`],
//! which returns where the loop would have gone. Every register but `eax`
//! comes back as it was; `eax` (the loop index) and the flags are dead at both
//! exits, which [`Site`]'s masks pin.

use crate::code::{
	Mode, StubPage, branch_target, byond_module, detour, expect_mask, expect_stock, live, mode,
	pin_library, rel32, rel32_target, require_checked_build, resolve, write_code,
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use byond_scan::{Anchor, Extract};
use parking_lot::Mutex;
use rustc_hash::FxHashSet;
use std::{
	arch::naked_asm,
	io::Write,
	mem, slice,
	sync::{
		OnceLock,
		atomic::{
			AtomicBool, AtomicU64, AtomicUsize,
			Ordering::{Relaxed, SeqCst},
		},
	},
};

/// Vectors shorter than this keep BYOND's scan, which is cheaper than the
/// trip through [`scan_entry`] there.
const SMALL: u32 = 256;
/// [`TRACKED`] when no vector is: never a `&data`.
const NONE: usize = usize::MAX;

/// `push edi; push esi; push ebx; sub esp, 10h`, which the detour moves.
const APPEND_ENTRY: [u8; 6] = [0x57, 0x56, 0x53, 0x83, 0xEC, 0x10];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Reg {
	Ecx,
	Edx,
	Ebx,
	Ebp,
	Esi,
	Edi,
}

impl Reg {
	/// The register's slot in what `pushad` stored.
	fn slot(self) -> usize {
		match self {
			Reg::Edi => 0,
			Reg::Esi => 1,
			Reg::Ebp => 2,
			Reg::Ebx => 4,
			Reg::Edx => 5,
			Reg::Ecx => 6,
		}
	}

	/// Its number in an instruction's ModRM byte.
	fn number(self) -> u8 {
		match self {
			Reg::Ecx => 1,
			Reg::Edx => 2,
			Reg::Ebx => 3,
			Reg::Ebp => 5,
			Reg::Esi => 6,
			Reg::Edi => 7,
		}
	}
}

/// What a scan compares each value's type byte with: the low byte of a
/// register, or a constant.
#[derive(Clone, Copy)]
enum Ty {
	Reg(Reg),
	Imm(u8),
}

/// One scan. Its loop, from `L`: `cmp TYPE, byte [DATA+eax*8]; jne tail;
/// cmp VALUE, [DATA+eax*8+4]; jne tail`, then FOUND; the tail is `add eax, 1;
/// cmp eax, COUNT; jz MISSING`, back into `L`.
struct Site {
	/// For the stats.
	name: &'static str,
	recipe: &'static str,
	/// `jmp short L`, and the tail's `jz`, as distances back from `L`.
	jump: usize,
	jz: usize,
	ty: Ty,
	value: Reg,
	data: Reg,
	count: Reg,
	/// Where `&data` and `&count` sit above `esp` at `L`.
	pdata: usize,
	pcount: usize,
	/// BYOND's code at MISSING: through the first writes of `eax` and the
	/// flags, ending in the `call add_to_loc_list` that appends the value.
	missing: &'static str,
	/// Where FOUND's `jmp` sits (from FOUND) and the code it lands on, through
	/// the first writes of `eax` and the flags, for the scans whose recipe mask
	/// ends there. The others' masks cover those writes.
	found_jump: Option<(usize, &'static str)>,
}

impl Site {
	/// FOUND, the code after the loop's second `jne`.
	fn found(&self, l: usize) -> usize {
		l + match self.ty {
			Ty::Reg(_) => 11,
			Ty::Imm(_) => 12,
		}
	}
}

const GATHER_MISSING: &str =
	"83 EC 0C FF B4 24 90 00 00 00 FF B4 24 90 00 00 00 FF 74 24 44 FF 74 24 1C FF 74 24 1C E8";
const GATHER_OVERLAP_MISSING: &str =
	"83 EC 0C FF B4 24 90 00 00 00 FF B4 24 90 00 00 00 FF 74 24 44 FF 74 24 2C FF 74 24 2C E8";
/// Where the two overlap scans' FOUND goes: `jnb` past the last overlapping
/// thing to the function's epilogue, which returns `eax` (stock: the loop
/// index, a value no caller uses), else the next one.
const GATHER_OVERLAP_NEXT: &str = "83 C3 01 39 FB 0F 83 69 FE FF FF 8B 44 24 58";

/// From IDA on 1687; `tests` checks every register and offset against the
/// recipe masks.
const SITES: [Site; 6] = [
	Site {
		name: "cell_objs",
		recipe: "loc_list_scan_cell_objs",
		jump: 0x10,
		jz: 6,
		ty: Ty::Reg(Reg::Ecx),
		value: Reg::Ebx,
		data: Reg::Edx,
		count: Reg::Ebp,
		pdata: 0x30,
		pcount: 0x84,
		missing: GATHER_MISSING,
		found_jump: None,
	},
	Site {
		name: "cell_mobs",
		recipe: "loc_list_scan_cell_mobs",
		jump: 0x10,
		jz: 6,
		ty: Ty::Reg(Reg::Ecx),
		value: Reg::Ebx,
		data: Reg::Edx,
		count: Reg::Ebp,
		pdata: 0x30,
		pcount: 0x84,
		missing: GATHER_MISSING,
		found_jump: None,
	},
	Site {
		name: "cell_overlap_mobs",
		recipe: "loc_list_scan_cell_overlap_mobs",
		jump: 0x12,
		jz: 6,
		ty: Ty::Imm(3),
		value: Reg::Esi,
		data: Reg::Edx,
		count: Reg::Ecx,
		pdata: 0x30,
		pcount: 0x84,
		missing: GATHER_OVERLAP_MISSING,
		found_jump: None,
	},
	Site {
		name: "cell_overlap_objs",
		recipe: "loc_list_scan_cell_overlap_objs",
		jump: 0x12,
		jz: 2,
		ty: Ty::Imm(2),
		value: Reg::Esi,
		data: Reg::Edx,
		count: Reg::Ecx,
		pdata: 0x30,
		pcount: 0x84,
		missing: GATHER_OVERLAP_MISSING,
		found_jump: Some((0, GATHER_OVERLAP_NEXT)),
	},
	Site {
		name: "view_container",
		recipe: "loc_list_scan_view_container",
		jump: 0x11,
		jz: 6,
		ty: Ty::Reg(Reg::Ebx),
		value: Reg::Esi,
		data: Reg::Ecx,
		count: Reg::Edi,
		pdata: 0x24,
		pcount: 0xB4,
		missing: "89 54 24 28 83 EC 0C FF B4 24 C0 00 00 00 FF B4 24 C0 00 00 00 FF 74 24 38 83 \
		          EC 08 66 0F D6 04 24 E8",
		found_jump: None,
	},
	Site {
		name: "view_area",
		recipe: "loc_list_scan_view_area",
		jump: 0x14,
		jz: 6,
		ty: Ty::Reg(Reg::Ecx),
		value: Reg::Ebx,
		data: Reg::Edx,
		count: Reg::Ebp,
		pdata: 0x24,
		pcount: 0xB4,
		missing: "8B 6C 24 64 8B 5C 24 50 83 EC 0C FF B4 24 C0 00 00 00 FF B4 24 C0 00 00 00 FF \
		          74 24 38 FF 74 24 44 FF 74 24 44 E8",
		found_jump: Some((8, "8B 44 24 48 8A 5C 24 44 83 EC 0C")),
	},
];

/// The vector the set holds: where its data pointer and count are kept, and
/// what they were when the set last saw them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Seen {
	pdata: usize,
	pcount: usize,
	data: usize,
	count: u32,
}

/// A value as the scans compare it: the type byte and the data word.
fn key([ty, value]: [u32; 2]) -> u64 {
	(u64::from(ty as u8) << 32) | u64::from(value)
}

#[derive(Default)]
struct Index {
	seen: Option<Seen>,
	keys: FxHashSet<u64>,
}

impl Index {
	/// Points the set at `now`, refilling it from `values` (the vector's
	/// contents) unless it already holds exactly that vector. True when it
	/// refilled.
	fn track(&mut self, now: Seen, values: &[[u32; 2]]) -> bool {
		if self.seen == Some(now) {
			return false;
		}
		self.keys.clear();
		self.keys.extend(values.iter().copied().map(key));
		self.seen = Some(now);
		true
	}

	/// After `add_to_loc_list` appended `value` to the vector that was
	/// `before` and is `after` now, `stored` being its new last value (`None`
	/// if the count did not grow by one). The set follows the vector only if
	/// it held `before` and the append put `value` at the end.
	fn appended(&mut self, before: Seen, after: Seen, stored: Option<[u32; 2]>, value: [u32; 2]) {
		if self.seen != Some(before) || stored != Some(value) {
			self.seen = None;
			return;
		}
		self.keys.insert(key(value));
		self.seen = Some(after);
	}

	/// The `&data` the append filter watches.
	fn tracked(&self) -> usize {
		self.seen.map_or(NONE, |seen| seen.pdata)
	}
}

static INDEX: Mutex<Index> = Mutex::new(Index {
	seen: None,
	keys: FxHashSet::with_hasher(rustc_hash::FxBuildHasher),
});
/// [`Index::tracked`], kept where the append filter on the stub page reads it.
static TRACKED: AtomicUsize = AtomicUsize::new(NONE);
/// `add_to_loc_list`'s trampoline, which the append filter jumps through.
static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
/// Set once every jump is in; until then [`scan`] answers as BYOND would.
static ENABLED: AtomicBool = AtomicBool::new(false);
static CHECK: AtomicBool = AtomicBool::new(false);
/// `pthread_self`, not `gettid`, which is a system call on every scan.
static GAME_THREAD: AtomicUsize = AtomicUsize::new(0);
/// Per site: FOUND and MISSING.
static EXITS: OnceLock<[(usize, usize); SITES.len()]> = OnceLock::new();

static REBUILDS: AtomicU64 = AtomicU64::new(0);
static OTHER_THREAD: AtomicU64 = AtomicU64::new(0);
static TRACKED_GROWS: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static MISMATCHED: AtomicU64 = AtomicU64::new(0);
static REPORTED: AtomicBool = AtomicBool::new(false);
static FOUND: [AtomicU64; SITES.len()] = [const { AtomicU64::new(0) }; SITES.len()];
static MISSING: [AtomicU64; SITES.len()] = [const { AtomicU64::new(0) }; SITES.len()];

fn this_thread() -> usize {
	// SAFETY: pthread_self has no preconditions.
	unsafe { libc::pthread_self() as usize }
}

fn on_game_thread() -> bool {
	this_thread() == GAME_THREAD.load(Relaxed)
}

fn publish(index: &Index) {
	TRACKED.store(index.tracked(), Relaxed);
}

type Append = unsafe extern "C" fn(u32, u32, *mut usize, *mut u32, *mut u32);

/// Where the append filter sends an append through the tracked `&data`.
unsafe extern "C" fn append_tracked(
	ty: u32,
	value: u32,
	pdata: *mut usize,
	capacity: *mut u32,
	pcount: *mut u32,
) {
	// SAFETY: the trampoline stored before the detour went live, called with
	// BYOND's own arguments: live slots for the vector's data, capacity and
	// count, and after the call `data` holds `count` values.
	unsafe {
		let original: Append = mem::transmute(ORIGINAL.load(Relaxed));
		if !on_game_thread() {
			OTHER_THREAD.fetch_add(1, Relaxed);
			let mut index = INDEX.lock();
			index.seen = None;
			publish(&index);
			drop(index);
			return original(ty, value, pdata, capacity, pcount);
		}
		let before = Seen {
			pdata: pdata as usize,
			pcount: pcount as usize,
			data: *pdata,
			count: *pcount,
		};
		original(ty, value, pdata, capacity, pcount);
		let after = Seen {
			data: *pdata,
			count: *pcount,
			..before
		};
		let stored = (after.count == before.count.wrapping_add(1))
			.then(|| *(after.data as *const [u32; 2]).add(before.count as usize));
		let mut index = INDEX.lock();
		index.appended(before, after, stored, [ty, value]);
		if index.seen.is_some() && after.data != before.data {
			TRACKED_GROWS.fetch_add(1, Relaxed);
		}
		publish(&index);
	}
}

/// What `pushad` stored: `edi`, `esi`, `ebp`, `esp`, `ebx`, `edx`, `ecx`,
/// `eax`.
type Regs = [u32; 8];

/// One scan of a vector of [`SMALL`] or more values: site `site`'s registers
/// `regs`, and `stack` the `esp` its loop runs with. Returns FOUND or
/// MISSING.
///
/// # Safety
/// Only [`scan_entry`] calls this, with a site's registers as they were at
/// `L`.
unsafe extern "C" fn scan(site: usize, regs: &Regs, stack: usize) -> usize {
	let info = &SITES[site];
	let (found, missing) = EXITS.get().expect("set before any jump is written")[site];
	let ty = match info.ty {
		Ty::Reg(reg) => regs[reg.slot()],
		Ty::Imm(ty) => u32::from(ty),
	};
	let value = regs[info.value.slot()];
	let data = regs[info.data.slot()] as usize;
	let count = regs[info.count.slot()];
	// SAFETY: BYOND loaded `data` and `count` to scan exactly these values,
	// and `&data` and `&count` from these stack slots ([`Site`]).
	let (values, now) = unsafe {
		let now = Seen {
			pdata: *((stack + info.pdata) as *const usize),
			pcount: *((stack + info.pcount) as *const usize),
			data,
			count,
		};
		(
			slice::from_raw_parts(data as *const [u32; 2], count as usize),
			now,
		)
	};
	let wanted = key([ty, value]);
	let stock = || values.iter().any(|&pair| key(pair) == wanted);
	let pick = |hit: bool| if hit { found } else { missing };
	if !ENABLED.load(Relaxed) {
		return pick(stock());
	}
	if !on_game_thread() {
		OTHER_THREAD.fetch_add(1, Relaxed);
		return pick(stock());
	}
	let mut index = INDEX.lock();
	if index.track(now, values) {
		REBUILDS.fetch_add(1, Relaxed);
		publish(&index);
	}
	let hit = index.keys.contains(&wanted);
	drop(index);
	let counter = if hit { &FOUND } else { &MISSING };
	counter[site].fetch_add(1, Relaxed);
	if !CHECK.load(Relaxed) {
		return pick(hit);
	}
	let stock = stock();
	CHECKED.fetch_add(1, Relaxed);
	if stock != hit {
		MISMATCHED.fetch_add(1, Relaxed);
		if !REPORTED.swap(true, SeqCst) {
			let _ = writeln!(
				std::io::stderr(),
				"byond-speedups: loc_list_index mismatch: {} on {count} values: set says {hit}, \
				 BYOND {stock}",
				info.name
			);
		}
	}
	pick(stock)
}

/// From a site's stub, with the site number pushed: [`scan`] on a 16-byte
/// aligned stack, then a jump to its answer with every register but `eax` as
/// it was, `xmm0`-`xmm7` included.
#[unsafe(naked)]
unsafe extern "C" fn scan_entry() {
	naked_asm!(
		"pushad",
		"mov ebp, esp",
		"and esp, -16",
		"sub esp, 144",
		"movaps [esp + 16], xmm0",
		"movaps [esp + 32], xmm1",
		"movaps [esp + 48], xmm2",
		"movaps [esp + 64], xmm3",
		"movaps [esp + 80], xmm4",
		"movaps [esp + 96], xmm5",
		"movaps [esp + 112], xmm6",
		"movaps [esp + 128], xmm7",
		"mov eax, [ebp + 32]",
		"mov [esp], eax",
		"mov [esp + 4], ebp",
		"lea eax, [ebp + 36]",
		"mov [esp + 8], eax",
		"call {scan}",
		"movaps xmm0, [esp + 16]",
		"movaps xmm1, [esp + 32]",
		"movaps xmm2, [esp + 48]",
		"movaps xmm3, [esp + 64]",
		"movaps xmm4, [esp + 80]",
		"movaps xmm5, [esp + 96]",
		"movaps xmm6, [esp + 112]",
		"movaps xmm7, [esp + 128]",
		"mov esp, ebp",
		"mov [esp + 28], eax",
		"popad",
		"lea esp, [esp + 4]",
		"jmp eax",
		scan = sym scan,
	)
}

/// A scan recipe's mask, and where `L` is in it.
fn recipe_mask(name: &str) -> Result<(&'static str, usize), String> {
	let recipe = SPEEDUPS_CATALOG
		.iter()
		.find(|recipe| recipe.name == name)
		.ok_or_else(|| format!("{name} is not in SPEEDUPS_CATALOG"))?;
	match (&recipe.anchor, &recipe.extract) {
		(Anchor::Signature(_, mask), Extract::Offset(offset)) => Ok((mask, *offset as usize)),
		_ => Err(format!("{name} is not a mask with an offset")),
	}
}

fn mask_len(mask: &str) -> usize {
	mask.split_whitespace().count()
}

/// The target of the `jmp` (short or near) at `at`.
fn jump_target(at: usize) -> Result<usize, String> {
	match live(at, 1)[0] {
		0xEB => Ok(branch_target(at)),
		0xE9 => Ok(rel32_target(at)),
		other => Err(format!("{at:#x}: expected a jmp, found {other:#04x}")),
	}
}

/// Checks a site's code and returns its `L`, FOUND and MISSING.
fn check_site(
	module: &byond_scan::Module,
	build: u32,
	site: &Site,
	append: usize,
) -> Result<(usize, usize, usize), String> {
	let l = resolve(module, build, SPEEDUPS_CATALOG, site.recipe)?;
	let (mask, offset) = recipe_mask(site.recipe)?;
	expect_mask(l - offset, mask, site.recipe)?;
	let missing = branch_target(l - site.jz);
	expect_mask(missing, site.missing, site.recipe)?;
	let call = missing + mask_len(site.missing) - 1;
	if rel32_target(call) != append {
		return Err(format!(
			"{}: the call at {call:#x} is not add_to_loc_list",
			site.recipe
		));
	}
	let found = site.found(l);
	if let Some((at, next)) = site.found_jump {
		expect_mask(jump_target(found + at)?, next, site.recipe)?;
	}
	Ok((l, found, missing))
}

/// `BYOND_SPEEDUPS_LOC_LIST_INDEX`.
pub fn install() -> Result<(), String> {
	let mode = mode("BYOND_SPEEDUPS_LOC_LIST_INDEX")?;
	if mode == Mode::Off {
		return Ok(());
	}
	let (module, build) = byond_module()?;
	require_checked_build(build, "view list index")?;
	let append = resolve(&module, build, SPEEDUPS_CATALOG, "add_to_loc_list")?;
	expect_stock(append, &APPEND_ENTRY, "add_to_loc_list's entry")?;
	let checked = SITES
		.iter()
		.map(|site| check_site(&module, build, site, append))
		.collect::<Result<Vec<_>, _>>()?;
	pin_library()?;

	let mut page = StubPage::new()?;
	// mov eax, [esp+0Ch]; cmp eax, [TRACKED]; je +6; jmp [ORIGINAL];
	// jmp append_tracked
	let tracked = (TRACKED.as_ptr() as u32).to_le_bytes();
	let original = (ORIGINAL.as_ptr() as u32).to_le_bytes();
	let filter = page.push(
		&[
			&[0x8B, 0x44, 0x24, 0x0C, 0x3B, 0x05],
			&tracked,
			&[0x74, 0x06, 0xFF, 0x25],
			&original,
		],
		append_tracked as *const () as usize,
	);
	// cmp COUNT, SMALL; jb L; push site; jmp scan_entry
	let stubs: Vec<usize> = SITES
		.iter()
		.zip(&checked)
		.enumerate()
		.map(|(number, (site, &(l, _, _)))| {
			let start =
				page.push_code(&[&[0x81, 0xF8 | site.count.number()], &SMALL.to_le_bytes()]);
			page.push(
				&[&[0x0F, 0x82], &rel32(start + 7, l), &[0x6A, number as u8]],
				scan_entry as *const () as usize,
			);
			start
		})
		.collect();
	page.finish()?;

	EXITS
		.set(std::array::from_fn(|number| {
			let (_, found, missing) = checked[number];
			(found, missing)
		}))
		.map_err(|_| "view list index installed twice".to_owned())?;
	GAME_THREAD.store(this_thread(), Relaxed);
	CHECK.store(mode == Mode::Check, Relaxed);
	detour(append, filter, &ORIGINAL, "add_to_loc_list")?;
	for ((site, &(l, _, _)), stub) in SITES.iter().zip(&checked).zip(stubs) {
		let jump = l - site.jump;
		let mut jmp = [0xE9, 0, 0, 0, 0];
		jmp[1..].copy_from_slice(&rel32(jump, stub));
		write_code(jump, &jmp)?;
	}
	ENABLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	let sites = SITES.iter().enumerate().map(|(number, site)| {
		format!(
			"loc_list_index_{0}_found={1} loc_list_index_{0}_missing={2}",
			site.name,
			FOUND[number].load(Relaxed),
			MISSING[number].load(Relaxed)
		)
	});
	[format!(
		"loc_list_index={} loc_list_index_rebuilds={} loc_list_index_other_thread={} \
		 loc_list_index_tracked_grows={} loc_list_index_checked={} loc_list_index_mismatched={}",
		u8::from(ENABLED.load(Relaxed)),
		REBUILDS.load(Relaxed),
		OTHER_THREAD.load(Relaxed),
		TRACKED_GROWS.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHED.load(Relaxed)
	)]
	.into_iter()
	.chain(sites)
	.collect::<Vec<_>>()
	.join(" ")
}

#[cfg(test)]
mod tests {
	use super::{Index, Reg, SITES, Seen, Site, Ty, key, recipe_mask};
	use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
	use std::collections::HashMap;

	fn reg32(reg: Reg) -> Register {
		match reg {
			Reg::Ecx => Register::ECX,
			Reg::Edx => Register::EDX,
			Reg::Ebx => Register::EBX,
			Reg::Ebp => Register::EBP,
			Reg::Esi => Register::ESI,
			Reg::Edi => Register::EDI,
		}
	}

	fn reg8(reg: Reg) -> Register {
		match reg {
			Reg::Ecx => Register::CL,
			Reg::Edx => Register::DL,
			Reg::Ebx => Register::BL,
			Reg::Ebp | Reg::Esi | Reg::Edi => Register::None,
		}
	}

	/// What a register or stack word holds: the word in stack slot `[esp+N]`,
	/// or what that word points at.
	#[derive(Clone, Copy, PartialEq, Eq, Debug)]
	enum Held {
		Slot(u32),
		Through(u32),
	}

	#[derive(PartialEq, Eq, Debug)]
	enum Other {
		Reg(Register),
		Imm(u8),
	}

	/// A site's recipe mask decoded at ip 0, and `L`.
	fn decode(site: &Site) -> (Vec<Instruction>, usize) {
		let (mask, l) = recipe_mask(site.recipe).expect("a scan recipe");
		// the only wildcards are an absolute address past FOUND
		let bytes: Vec<u8> = mask
			.split_whitespace()
			.map(|token| u8::from_str_radix(token, 16).unwrap_or(0))
			.collect();
		let code = Decoder::with_ip(32, &bytes, 0, DecoderOptions::NONE)
			.into_iter()
			.collect();
		(code, l)
	}

	fn stack_slot(ins: &Instruction) -> Option<u32> {
		(ins.memory_base() == Register::ESP && ins.memory_index() == Register::None)
			.then(|| ins.memory_displacement32())
	}

	/// Follows the moves from the mask's start to `L`: what each register
	/// holds there.
	fn trace(code: &[Instruction], l: usize) -> HashMap<Register, Held> {
		let mut regs = HashMap::new();
		let mut stack = HashMap::new();
		for ins in code.iter().take_while(|ins| (ins.ip32() as usize) < l) {
			let target = ins.op0_register();
			let full = target == target.full_register32();
			match (ins.mnemonic(), ins.op0_kind(), ins.op1_kind()) {
				(Mnemonic::Mov, OpKind::Register, OpKind::Memory) if full => {
					let held = match stack_slot(ins) {
						Some(slot) => Some(*stack.get(&slot).unwrap_or(&Held::Slot(slot))),
						None => match regs.get(&ins.memory_base()) {
							Some(&Held::Slot(slot))
								if ins.memory_index() == Register::None
									&& ins.memory_displacement32() == 0 =>
							{
								Some(Held::Through(slot))
							}
							_ => None,
						},
					};
					match held {
						Some(held) => regs.insert(target, held),
						None => regs.remove(&target),
					};
				}
				(Mnemonic::Mov, OpKind::Register, OpKind::Register) if full => {
					match regs.get(&ins.op1_register()).copied() {
						Some(held) => regs.insert(target, held),
						None => regs.remove(&target),
					};
				}
				(Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Je | Mnemonic::Jmp, ..) => {}
				_ => {
					if ins.op0_kind() == OpKind::Register {
						regs.remove(&target.full_register32());
					}
					if ins.op0_kind() == OpKind::Memory
						&& let Some(slot) = stack_slot(ins)
					{
						let source = ins.op1_register();
						match regs.get(&source).copied() {
							Some(held) if ins.mnemonic() == Mnemonic::Mov => {
								stack.insert(slot, held)
							}
							_ => stack.remove(&slot),
						};
					}
				}
			}
		}
		regs
	}

	/// A loop compare's memory displacement off `DATA + eax*8`, and its other
	/// operand.
	fn compare(ins: &Instruction, data: Register) -> (u32, Other) {
		assert_eq!(ins.mnemonic(), Mnemonic::Cmp);
		assert_eq!(
			(
				ins.memory_base(),
				ins.memory_index(),
				ins.memory_index_scale()
			),
			(data, Register::EAX, 8)
		);
		let other = if ins.op0_kind() == OpKind::Memory {
			match ins.op1_kind() {
				OpKind::Immediate8 => Other::Imm(ins.immediate8()),
				_ => Other::Reg(ins.op1_register()),
			}
		} else {
			Other::Reg(ins.op0_register())
		};
		(ins.memory_displacement32(), other)
	}

	#[test]
	fn masks_match_the_site_table() {
		for site in &SITES {
			let (code, l) = decode(site);
			let at = |ip: usize| {
				code.iter()
					.find(|ins| ins.ip32() as usize == ip)
					.unwrap_or_else(|| panic!("{}: no instruction at +{ip:#x}", site.recipe))
			};
			let jump = at(l - site.jump);
			assert_eq!(
				(jump.mnemonic(), jump.near_branch32() as usize),
				(Mnemonic::Jmp, l),
				"{}",
				site.recipe
			);
			assert_eq!(at(l - site.jz).mnemonic(), Mnemonic::Je, "{}", site.recipe);
			let bound = at(l - site.jz - 2);
			assert_eq!(
				(bound.mnemonic(), bound.op0_register(), bound.op1_register()),
				(Mnemonic::Cmp, Register::EAX, reg32(site.count)),
				"{}",
				site.recipe
			);

			let data = reg32(site.data);
			let first = at(l);
			let ty = match site.ty {
				Ty::Reg(reg) => Other::Reg(reg8(reg)),
				Ty::Imm(ty) => Other::Imm(ty),
			};
			assert_eq!(compare(first, data), (0, ty), "{}", site.recipe);
			let first_jne = at(first.next_ip32() as usize);
			let second = at(first_jne.next_ip32() as usize);
			assert_eq!(
				compare(second, data),
				(4, Other::Reg(reg32(site.value))),
				"{}",
				site.recipe
			);
			let second_jne = at(second.next_ip32() as usize);
			for jne in [first_jne, second_jne] {
				assert_eq!(jne.mnemonic(), Mnemonic::Jne, "{}", site.recipe);
			}
			assert_eq!(
				second_jne.next_ip32() as usize,
				site.found(l),
				"{}",
				site.recipe
			);
			if let Some((offset, _)) = site.found_jump {
				assert_eq!(
					at(site.found(l) + offset).mnemonic(),
					Mnemonic::Jmp,
					"{}",
					site.recipe
				);
			}

			let held = trace(&code, l);
			assert_eq!(
				held.get(&data),
				Some(&Held::Through(site.pdata as u32)),
				"{}: DATA",
				site.recipe
			);
			assert_eq!(
				held.get(&reg32(site.count)),
				Some(&Held::Through(site.pcount as u32)),
				"{}: COUNT",
				site.recipe
			);
		}
	}

	fn seen(data: usize, count: u32) -> Seen {
		Seen {
			pdata: 0x100,
			pcount: 0x104,
			data,
			count,
		}
	}

	#[test]
	fn a_moved_or_resized_vector_is_read_again() {
		let mut index = Index::default();
		// an obj and a mob with the same id
		let values = [[2, 10], [3, 10]];
		assert!(index.track(seen(0x1000, 2), &values));
		assert!(!index.track(seen(0x1000, 2), &values));
		let grown = [[2, 10], [3, 10], [2, 11]];
		assert!(index.track(seen(0x1000, 3), &grown));
		assert!(index.keys.contains(&key([2, 11])));
		// a mob with an obj's id is a different value
		assert!(!index.keys.contains(&key([3, 11])));
		assert!(index.track(seen(0x2000, 3), &grown));
	}

	#[test]
	fn an_append_that_does_not_continue_the_vector_lets_it_go() {
		let mut index = Index::default();
		index.track(seen(0x1000, 2), &[[2, 10], [3, 10]]);
		index.appended(seen(0x1000, 2), seen(0x3000, 3), Some([2, 11]), [2, 11]);
		assert_eq!(index.seen, Some(seen(0x3000, 3)));
		assert!(index.keys.contains(&key([2, 11])));

		// another vector in the same slot
		index.appended(seen(0x5000, 7), seen(0x5000, 8), Some([2, 12]), [2, 12]);
		assert_eq!(index.seen, None);

		// an append that did not grow the vector
		index.track(seen(0x1000, 2), &[[2, 10], [3, 10]]);
		index.appended(seen(0x1000, 2), seen(0x1000, 2), None, [2, 13]);
		assert_eq!(index.seen, None);
	}
}
