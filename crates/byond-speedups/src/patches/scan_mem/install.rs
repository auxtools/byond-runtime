// SPDX-License-Identifier: MPL-2.0

//! Target resolution, stock byte verification, and mid-function stub
//! installation for `BYOND_SPEEDUPS_SCAN_MEM` (516.1687 Linux).

use super::{
	AssocTreeDetachFn, AssocTreeFindFn, AssocTreeMinFn, AssocTreeRemoveFn, AssocTreeSuccessorFn,
	DEFAULT_MODE, GLOBALS, Globals, INSTALLED, MODE_TAG, THREADS_CONFIGURED, TurfVarScanFn,
	check_tail_trampoline, part2_check_entry, part2_on_entry,
};
use crate::code::{
	InstallCtx, JMP, Mode, StubPage, expect_mask, live, mode_default, operand, rel32_target,
	write_rel32_branch,
};
use byond_catalog::linux::{
	CENSUS_CATALOG, COUNT_DELTA, JIT_CATALOG, SPEEDUPS_CATALOG, TRACY_CATALOG,
};
use std::{mem, sync::atomic::Ordering::Relaxed};

const MAX_THREADS: usize = 64;
const DEFAULT_MAX_THREADS: usize = 16;

// Verified on 516.1687 Linux (`0x3775A0`, `0x37793D`, `0x377E58`).
const SCAN_MEM_PROLOGUE_STOCK: [u8; 7] = [0x55, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x3C];
const PART2_SITE_MASK: &str =
	"0F B6 44 24 10 80 3C 24 00 89 44 24 14 0F 84 ?? ?? ?? ?? A1 ?? ?? ?? ?? 8D 70 FF 85 C0 74";
const PART2_PATCH_OFF: usize = 0x13;
const PART2_PATCH_LEN: usize = 5;
const PART2_RESUME_OFF: usize = 0x18;
const SCAN_MEM_TAIL_CHECK_OFF: usize = 0x8B8;
const SCAN_MEM_TAIL_JMP_OFF: usize = 0x8C7;
const SCAN_MEM_TAIL_MASK: &str = "8B 44 24 14 89 44 24 50 83 C4 3C 5B 5E 5F 5D E9 ?? ?? ?? ??";

fn resolve_thread_count() -> Result<usize, String> {
	match std::env::var("BYOND_SPEEDUPS_SCAN_MEM_THREADS") {
		Ok(raw) if !raw.is_empty() => {
			let n: usize = raw.parse().map_err(|_| {
				format!("BYOND_SPEEDUPS_SCAN_MEM_THREADS must be 1..={MAX_THREADS}, not {raw:?}")
			})?;
			if !(1..=MAX_THREADS).contains(&n) {
				return Err(format!(
					"BYOND_SPEEDUPS_SCAN_MEM_THREADS must be 1..={MAX_THREADS}, not {n}"
				));
			}
			Ok(n)
		}
		_ => Ok(std::thread::available_parallelism()
			.map_or(1, usize::from)
			.min(DEFAULT_MAX_THREADS)),
	}
}

/// Builds the `Mode::On` stub patched into `scan_mem_part2_site + 0x13`.
///
/// Only intercepts `flags == 8` (`[esp + 0x10] == 8`). Calls `hook() -> u32`
/// with a 16-byte aligned stack; a nonzero return tears down `scan_mem`'s
/// verified 0x3C+4-reg frame and returns directly to `erase_ref`, while zero
/// (or non-8 flags) executes the displaced 5-byte `mov eax, ds:[imm32]` and
/// jumps back to `resume_addr`.
fn build_part2_on_stub(
	stubs: &mut StubPage,
	hook: usize,
	displaced: [u8; 5],
	resume_addr: usize,
) -> usize {
	let hook_addr = (hook as u32).to_le_bytes();
	let stub_start = stubs.push_code(&[
		// cmp byte ptr [esp + 0x10], 8 ; jne +0x1C (to `displaced`)
		&[0x80, 0x7C, 0x24, 0x10, 0x08, 0x75, 0x1C],
		// push ebp ; mov ebp, esp ; and esp, -16 ; mov eax, hook ; call eax
		&[0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0, 0xB8],
		&hook_addr,
		// mov esp, ebp ; pop ebp ; test eax, eax ; jz +0x08 (to `displaced`)
		&[0xFF, 0xD0, 0x89, 0xEC, 0x5D, 0x85, 0xC0, 0x74, 0x08],
		// add esp, 0x3C ; pop ebx ; pop esi ; pop edi ; pop ebp ; ret
		&[0x83, 0xC4, 0x3C, 0x5B, 0x5E, 0x5F, 0x5D, 0xC3],
	]);
	let _ = stubs.push(&[&displaced], resume_addr);
	stub_start
}

/// Builds the `Mode::Check` entry stub patched into
/// `scan_mem_part2_site + 0x13`. Runs `hook()` when `flags == 8`, then always
/// executes `displaced` and resumes stock Part 2 at `resume_addr`.
fn build_part2_check_entry_stub(
	stubs: &mut StubPage,
	hook: usize,
	displaced: [u8; 5],
	resume_addr: usize,
) -> usize {
	let hook_addr = (hook as u32).to_le_bytes();
	let stub_start = stubs.push_code(&[
		// cmp byte ptr [esp + 0x10], 8 ; jne +0x10 (to `displaced`)
		&[0x80, 0x7C, 0x24, 0x10, 0x08, 0x75, 0x10],
		// push ebp ; mov ebp, esp ; and esp, -16 ; mov eax, hook ; call eax
		&[0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0, 0xB8],
		&hook_addr,
		// mov esp, ebp ; pop ebp
		&[0xFF, 0xD0, 0x89, 0xEC, 0x5D],
	]);
	let _ = stubs.push(&[&displaced], resume_addr);
	stub_start
}

/// Installs the parallel hard-delete Part 2 scanner for `scan_mem`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let selected = mode_default("BYOND_SPEEDUPS_SCAN_MEM", DEFAULT_MODE)?;
	MODE_TAG.store(
		match selected {
			Mode::Off => 0,
			Mode::On => 1,
			Mode::Check => 2,
		},
		Relaxed,
	);
	if selected == Mode::Off {
		return Ok(());
	}

	let (module, build) = ctx.checked_byond("scan_mem")?;
	if build != 1687 {
		return Err(format!(
			"scan_mem: only checked on 516.1687, not 516.{build}"
		));
	}
	let threads = resolve_thread_count()?;

	let scan_mem = ctx.resolve(TRACY_CATALOG, "scan_mem")?;
	let part2_site = ctx.resolve(SPEEDUPS_CATALOG, "scan_mem_part2_site")?;
	let erasure_current_value = ctx.resolve(SPEEDUPS_CATALOG, "erasure_current_value")?;
	let value_tag_base_kind = ctx.resolve(SPEEDUPS_CATALOG, "value_tag_base_kind")?;
	let erasure_current_refcount = ctx.resolve(SPEEDUPS_CATALOG, "erasure_current_refcount")?;
	let pending_destructor_queue_a = ctx.resolve(SPEEDUPS_CATALOG, "pending_destructor_queue_a")?;
	let pending_destructor_queue_b = ctx.resolve(SPEEDUPS_CATALOG, "pending_destructor_queue_b")?;
	let move_cache_table_count = ctx.resolve(SPEEDUPS_CATALOG, "move_cache_table_count")?;
	let move_cache_table_ptr = ctx.resolve(SPEEDUPS_CATALOG, "move_cache_table_ptr")?;

	let datum_table_ptr = ctx.resolve_from_ott("datum_table_ptr")?;
	let atom_a_table_ptr = ctx.resolve_from_ott("atom_a_table_ptr")?;
	let atom_b_table_ptr = ctx.resolve_from_ott("atom_b_table_ptr")?;
	let area_table_ptr = ctx.resolve_from_ott("area_table_ptr")?;
	let image_table_ptr = ctx.resolve_from_ott("image_table_ptr")?;
	let list_table_ptr = ctx.resolve_from_ott("list_table_ptr")?;
	let alist_table_ptr = ctx.resolve(CENSUS_CATALOG, "alist_table_ptr")?;
	let alist_table_count = ctx.resolve(CENSUS_CATALOG, "alist_table_count")?;
	let turf_var_table = ctx.resolve(CENSUS_CATALOG, "turf_var_table")?;
	let cell_hash_bucket_mask = ctx.resolve(CENSUS_CATALOG, "cell_hash_bucket_mask")?;
	let filter_handle_table = ctx.resolve(JIT_CATALOG, "filter_handle_table")?;

	let assoc_tree_find = ctx.resolve(JIT_CATALOG, "assoc_tree_find")?;
	let assoc_tree_detach = ctx.resolve(JIT_CATALOG, "assoc_tree_detach")?;
	let assoc_tree_remove = ctx.resolve(JIT_CATALOG, "assoc_tree_remove")?;
	let assoc_tree_min = ctx.resolve(JIT_CATALOG, "assoc_tree_min")?;
	let assoc_tree_successor = ctx.resolve(JIT_CATALOG, "assoc_tree_successor")?;

	// Check `scan_mem`'s prologue against the scanner's clean on-disk copy so
	// `byond-tracy` having already detoured `scan_mem + 0` still succeeds.
	let prologue_off = scan_mem
		.checked_sub(module.range_start())
		.ok_or_else(|| format!("scan_mem {scan_mem:#x} outside module range"))?;
	let clean_prologue = module
		.range()
		.get(prologue_off..prologue_off + SCAN_MEM_PROLOGUE_STOCK.len())
		.ok_or_else(|| format!("scan_mem {scan_mem:#x} prologue outside module bytes"))?;
	if clean_prologue != SCAN_MEM_PROLOGUE_STOCK {
		return Err(format!(
			"scan_mem prologue at {scan_mem:#x} does not match expected 516.1687 frame"
		));
	}

	expect_mask(part2_site, PART2_SITE_MASK, "scan_mem_part2_site")?;
	expect_mask(
		scan_mem + SCAN_MEM_TAIL_CHECK_OFF,
		SCAN_MEM_TAIL_MASK,
		"scan_mem epilogue and turf_var tail-jump",
	)?;

	let atom_b_table_count = atom_b_table_ptr.wrapping_add_signed(COUNT_DELTA);
	let site_atom_b_count = operand(part2_site + PART2_PATCH_OFF + 1);
	if site_atom_b_count != atom_b_table_count {
		return Err(format!(
			"scan_mem_part2_site loads {site_atom_b_count:#x}, expected atom_b_table_count \
			 {atom_b_table_count:#x}"
		));
	}

	let patch_addr = part2_site + PART2_PATCH_OFF;
	let resume_addr = part2_site + PART2_RESUME_OFF;
	let tail_jmp_addr = scan_mem + SCAN_MEM_TAIL_JMP_OFF;
	let stock_turf_var_scan = rel32_target(tail_jmp_addr);
	let mut displaced = [0u8; 5];
	displaced.copy_from_slice(live(patch_addr, PART2_PATCH_LEN));

	ctx.pin_library()?;

	// SAFETY: every target and signature verified above against 516.1687 Linux.
	let globals = unsafe {
		Globals {
			threads,
			erasure_current_value,
			value_tag_base_kind,
			erasure_current_refcount,
			pending_destructor_queue_a,
			pending_destructor_queue_b,
			move_cache_table_count,
			move_cache_table_ptr,
			datum_table_ptr,
			datum_table_count: datum_table_ptr.wrapping_add_signed(COUNT_DELTA),
			atom_a_table_ptr,
			atom_a_table_count: atom_a_table_ptr.wrapping_add_signed(COUNT_DELTA),
			atom_b_table_ptr,
			atom_b_table_count,
			area_table_ptr,
			area_table_count: area_table_ptr.wrapping_add_signed(COUNT_DELTA),
			image_table_ptr,
			image_table_count: image_table_ptr.wrapping_add_signed(COUNT_DELTA),
			list_table_ptr,
			list_table_count: list_table_ptr.wrapping_add_signed(COUNT_DELTA),
			alist_table_ptr,
			alist_table_count,
			filter_handle_table_ptr: filter_handle_table,
			filter_handle_table_count: filter_handle_table.wrapping_add_signed(COUNT_DELTA),
			turf_var_table,
			cell_hash_bucket_mask,
			assoc_tree_find: mem::transmute::<usize, AssocTreeFindFn>(assoc_tree_find),
			assoc_tree_detach: mem::transmute::<usize, AssocTreeDetachFn>(assoc_tree_detach),
			assoc_tree_remove: mem::transmute::<usize, AssocTreeRemoveFn>(assoc_tree_remove),
			assoc_tree_min: mem::transmute::<usize, AssocTreeMinFn>(assoc_tree_min),
			assoc_tree_successor: mem::transmute::<usize, AssocTreeSuccessorFn>(
				assoc_tree_successor,
			),
			stock_turf_var_scan: mem::transmute::<usize, TurfVarScanFn>(stock_turf_var_scan),
		}
	};
	let _ = GLOBALS.set(globals);

	let mut stubs = StubPage::new()?;
	let stub_start = match selected {
		Mode::On => build_part2_on_stub(
			&mut stubs,
			part2_on_entry as *const () as usize,
			displaced,
			resume_addr,
		),
		Mode::Check => build_part2_check_entry_stub(
			&mut stubs,
			part2_check_entry as *const () as usize,
			displaced,
			resume_addr,
		),
		Mode::Off => unreachable!(),
	};
	stubs.finish()?;

	if selected == Mode::Check {
		write_rel32_branch(
			tail_jmp_addr,
			JMP,
			check_tail_trampoline as *const () as usize,
			5,
		)?;
	}
	write_rel32_branch(patch_addr, JMP, stub_start, PART2_PATCH_LEN)?;

	THREADS_CONFIGURED.store(threads, Relaxed);
	INSTALLED.store(1, Relaxed);
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::{StubPage, build_part2_check_entry_stub, build_part2_on_stub};
	use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic};
	use std::{
		arch::naked_asm,
		sync::atomic::{AtomicU32, Ordering::Relaxed},
	};

	static FAKE_ATOM_B_COUNT: AtomicU32 = AtomicU32::new(0x1234_5678);
	static HOOK_CALLS: AtomicU32 = AtomicU32::new(0);
	static HOOK_RET: AtomicU32 = AtomicU32::new(1);

	#[unsafe(naked)]
	unsafe extern "C" fn aligned_hook_probe() -> u32 {
		// Entry must satisfy SysV i386 `esp % 16 == 12`, so `sub esp, 0x1c`
		// lands on a 16-byte boundary for `movaps`.
		naked_asm!(
			"sub esp, 0x1c",
			"movaps [esp], xmm0",
			"add dword ptr [{calls}], 1",
			"mov eax, [{ret_val}]",
			"add esp, 0x1c",
			"ret",
			calls = sym HOOK_CALLS,
			ret_val = sym HOOK_RET,
		);
	}

	/// Mimics `scan_mem`'s exact frame (`push ebp/edi/esi/ebx; sub esp, 0x3C`)
	/// with `flags` stored at `[esp + 0x10]`, jumps into `stub`, and returns
	/// `eax` (`0x1111_1111` if stub tore down the frame directly, or `eax`
	/// loaded by `displaced` if stub jumped to `fake_resume`).
	#[unsafe(naked)]
	unsafe extern "C" fn run_like_scan_mem(_stub: usize, _flags: u32) -> u32 {
		naked_asm!(
			"push ebp",
			"push edi",
			"push esi",
			"push ebx",
			"sub esp, 0x3C",
			// Caller args sit at [esp + 0x50] (stub) and [esp + 0x54] (flags).
			"mov eax, [esp + 0x54]",
			"mov [esp + 0x10], eax",
			"mov ecx, [esp + 0x50]",
			"jmp ecx",
		);
	}

	#[unsafe(naked)]
	unsafe extern "C" fn fake_resume() {
		// Stub jumped here with `eax` loaded from `FAKE_ATOM_B_COUNT`; tear
		// down `run_like_scan_mem`'s frame and return `eax`.
		naked_asm!(
			"add esp, 0x3C",
			"pop ebx",
			"pop esi",
			"pop edi",
			"pop ebp",
			"ret",
		);
	}

	fn displaced_load_for_fake_count() -> [u8; 5] {
		let addr = (&raw const FAKE_ATOM_B_COUNT) as u32;
		let b = addr.to_le_bytes();
		[0xA1, b[0], b[1], b[2], b[3]]
	}

	#[test]
	fn on_stub_decodes_cleanly_and_branches_to_displaced_load() {
		let mut stubs = StubPage::new().expect("stub page");
		let displaced = [0xA1, 0x7C, 0x81, 0x7F, 0x00];
		let resume = 0x0037_7955usize;
		let start = build_part2_on_stub(&mut stubs, 0x1234_5678, displaced, resume);
		let mut decoder = Decoder::with_ip(32, stubs.bytes(), start as u64, DecoderOptions::NONE);
		let mut insns = Vec::new();
		while decoder.can_decode() {
			let insn = decoder.decode();
			assert_ne!(insn.code(), Code::INVALID);
			insns.push(insn);
		}
		let displaced_ip = insns
			.iter()
			.rev()
			.nth(1)
			.expect("displaced mov eax, ds:[imm32]")
			.ip();
		let jne = insns
			.iter()
			.find(|i| i.mnemonic() == Mnemonic::Jne)
			.expect("jne");
		let je = insns
			.iter()
			.find(|i| i.mnemonic() == Mnemonic::Je)
			.expect("je");
		let jmp = insns
			.iter()
			.find(|i| i.mnemonic() == Mnemonic::Jmp)
			.expect("jmp");
		assert_eq!(jne.near_branch_target(), displaced_ip);
		assert_eq!(je.near_branch_target(), displaced_ip);
		assert_eq!(jmp.near_branch_target(), resume as u64);
	}

	#[test]
	fn check_stub_decodes_cleanly_and_branches_to_displaced_load() {
		let mut stubs = StubPage::new().expect("stub page");
		let displaced = [0xA1, 0x7C, 0x81, 0x7F, 0x00];
		let resume = 0x0037_7955usize;
		let start = build_part2_check_entry_stub(&mut stubs, 0x1234_5678, displaced, resume);
		let mut decoder = Decoder::with_ip(32, stubs.bytes(), start as u64, DecoderOptions::NONE);
		let mut insns = Vec::new();
		while decoder.can_decode() {
			let insn = decoder.decode();
			assert_ne!(insn.code(), Code::INVALID);
			insns.push(insn);
		}
		let displaced_ip = insns
			.iter()
			.rev()
			.nth(1)
			.expect("displaced mov eax, ds:[imm32]")
			.ip();
		let jne = insns
			.iter()
			.find(|i| i.mnemonic() == Mnemonic::Jne)
			.expect("jne");
		let jmp = insns
			.iter()
			.find(|i| i.mnemonic() == Mnemonic::Jmp)
			.expect("jmp");
		assert_eq!(jne.near_branch_target(), displaced_ip);
		assert_eq!(jmp.near_branch_target(), resume as u64);
	}

	#[test]
	fn on_stub_executes_handled_fallback_and_non8_paths() {
		let mut stubs = StubPage::new().expect("stub page");
		let start = build_part2_on_stub(
			&mut stubs,
			aligned_hook_probe as *const () as usize,
			displaced_load_for_fake_count(),
			fake_resume as *const () as usize,
		);
		stubs.finish().expect("make stub executable");

		// flags == 8, hook returns 1 -> tears down frame directly without
		// executing displaced load.
		HOOK_CALLS.store(0, Relaxed);
		HOOK_RET.store(1, Relaxed);
		let ret = unsafe { run_like_scan_mem(start, 8) };
		assert_eq!(HOOK_CALLS.load(Relaxed), 1);
		assert_eq!(ret, 1);

		// flags == 8, hook returns 0 -> runs displaced load and resumes.
		HOOK_CALLS.store(0, Relaxed);
		HOOK_RET.store(0, Relaxed);
		let ret = unsafe { run_like_scan_mem(start, 8) };
		assert_eq!(HOOK_CALLS.load(Relaxed), 1);
		assert_eq!(ret, 0x1234_5678);

		// flags == 1 -> skips hook completely, runs displaced load and resumes.
		HOOK_CALLS.store(0, Relaxed);
		HOOK_RET.store(1, Relaxed);
		let ret = unsafe { run_like_scan_mem(start, 1) };
		assert_eq!(HOOK_CALLS.load(Relaxed), 0);
		assert_eq!(ret, 0x1234_5678);
	}

	#[test]
	fn check_stub_runs_hook_only_for_flags_8_and_always_resumes() {
		let mut stubs = StubPage::new().expect("stub page");
		let start = build_part2_check_entry_stub(
			&mut stubs,
			aligned_hook_probe as *const () as usize,
			displaced_load_for_fake_count(),
			fake_resume as *const () as usize,
		);
		stubs.finish().expect("make stub executable");

		HOOK_CALLS.store(0, Relaxed);
		let ret = unsafe { run_like_scan_mem(start, 8) };
		assert_eq!(HOOK_CALLS.load(Relaxed), 1);
		assert_eq!(ret, 0x1234_5678);

		HOOK_CALLS.store(0, Relaxed);
		let ret = unsafe { run_like_scan_mem(start, 0) };
		assert_eq!(HOOK_CALLS.load(Relaxed), 0);
		assert_eq!(ret, 0x1234_5678);
	}
}
