// SPDX-License-Identifier: MPL-2.0

//! Target resolution, stock byte verification, stub codegen, initial seeding,
//! and hook installation for `BYOND_SPEEDUPS_STRING_HASH` (516.1687 and
//! 516.1694 Linux).

use super::{
	GLOBALS, Globals, INSTALLED, MODE_TAG, ORIG_REBUILD_STRING_BST, ORIG_STRING_FIND_ID, STATE,
	StringEntry, hook_get_string_id_check_begin, hook_get_string_id_check_hit,
	hook_get_string_id_check_insert, hook_get_string_id_insert_on, hook_get_string_id_lookup_on,
	hook_rebuild_string_bst, hook_string_find_id, hook_string_release,
};
use crate::{
	byond::read,
	code::{
		InstallCtx, JMP, Mode, StubPage, detour, expect_mask, live, mode, operand, write_code,
		write_rel32_branch,
	},
};
use byond_catalog::linux::{
	AUXTOOLS_CATALOG, CATALOG, COUNT_DELTA, RECORDER_CATALOG, SPEEDUPS_CATALOG, TRACY_CATALOG,
};
use std::sync::atomic::Ordering::Relaxed;

// All instruction offsets and byte masks below are identical across 516.1687
// and 516.1694 Linux (verified in IDA).

// `get_string_id`:
// +0x42: `mov edx, [byond_strings_len]; mov eax, [byond_strings]` (11 bytes)
// +0x86: `jz +0xA8` (`74 20`); +0xA4..+0xAB: 4B align + `mov ebx, [ebx+4]`
// +0xAB: hit return path (`cmp byte [esp+0Ch], 0; ...`)
// +0xD0: empty-table miss allocation path
// +0x26B: `test ebp, ebp; jz +3; mov [ebp], esi`
// +0x2F7: `mov eax, [byond_strings]; mov [eax+ebx*4], esi` (8 bytes)
// +0x4D4: non-empty-table miss allocation path
const GET_ID_LOOKUP_OFF: usize = 0x42;
const GET_ID_LOOKUP_LEN: usize = 11;
const GET_ID_LOOKUP_RESUME_OFF: usize = 0x4D;
const GET_ID_HIT_JZ_OFF: usize = 0x86;
const GET_ID_CHECK_HIT_OFF: usize = 0xA4;
const GET_ID_CHECK_HIT_LEN: usize = 7;
const GET_ID_HIT_RETURN_OFF: usize = 0xAB;
const GET_ID_MISS_EMPTY_OFF: usize = 0xD0;
const GET_ID_INSERT_OFF: usize = 0x2F7;
const GET_ID_INSERT_LEN: usize = 8;
const GET_ID_INSERT_RESUME_OFF: usize = 0x2FF;
const GET_ID_MISS_NONEMPTY_OFF: usize = 0x4D4;

const GET_ID_LOOKUP_MASK: &str =
	"8D 74 24 20 8B 15 ?? ?? ?? ?? A1 ?? ?? ?? ?? 85 D2 74 7F 8B 18 31 FF EB";
const GET_ID_HIT_MASK: &str = "85 C0 74 20 83 C7 01 81 FF E9 03 00 00 75 CD 83 3D ?? ?? ?? ?? FF \
                               0F 85 30 03 00 00 31 FF EB BC 8D 74 26 00 8B 5B 04 80 7C 24 0C 00 \
                               75 14";
const GET_ID_MISS_EMPTY_MASK: &str = "8B 1D ?? ?? ?? ?? 31 ED 85 DB 0F 84";
const GET_ID_LINK_MASK: &str = "85 ED 74 03 89 75 00 89 5E 04 0F B6";
const GET_ID_INSERT_MASK: &str = "89 46 14 A1 ?? ?? ?? ?? 89 34 98 83 C4 4C 89 D8 5B 5E 5F 5D C3";
const GET_ID_MISS_NONEMPTY_MASK: &str = "8B 1D ?? ?? ?? ?? 85 DB 0F 85 FE FB FF FF E9 16 FC FF FF";

// `string_find_id`:
const FIND_ID_ENTRY_MASK: &str =
	"57 56 53 83 EC 20 8B 44 24 30 85 C0 74 69 80 38 00 74 64 89 04 24 89 E6";

// `string_release`:
// +0x36: past `RECORDER_CATALOG`'s 48-byte mask and `replay-recorder`'s entry
// detour; `esi = entry`, `[esp+0x0C] = id`.
// +0xEC: clears `byond_strings[id]`, pushes ID + entry onto freelists, frees
// `entry->data`; expects `ebx = entry`.
const RELEASE_PATCH_OFF: usize = 0x36;
const RELEASE_PATCH_LEN: usize = 11;
const RELEASE_RESUME_OFF: usize = 0x41;
const RELEASE_CLEANUP_OFF: usize = 0xEC;

const RELEASE_PATCH_MASK: &str =
	"8B 15 ?? ?? ?? ?? A1 ?? ?? ?? ?? 85 D2 0F 84 94 01 00 00 8B 18 31 FF 31 ED EB 1D";
const RELEASE_CLEANUP_MASK: &str =
	"A1 ?? ?? ?? ?? 8B 54 24 0C C7 04 90 00 00 00 00 8B 15 ?? ?? ?? ??";

// `rebuild_string_bst`:
// +0x00: `mov edx, [byond_strings_len]; mov byte [string_rebuild_in_progress],
// 1` +0x41..+0xA2: per-string BST insertion loop (skipped in `Mode::On` via `EB
// 5F`).
const REBUILD_BST_ENTRY_MASK: &str =
	"8B 15 ?? ?? ?? ?? C6 05 ?? ?? ?? ?? 01 85 D2 0F 84 2A 01 00 00";
const REBUILD_BST_INSERT_OFF: usize = 0x41;
const REBUILD_BST_INSERT_MASK: &str = "89 73 04 C7 43 08 00 00 00 00 C7 43 0C 00 00 00 00 8B 15 \
                                       ?? ?? ?? ?? 85 D2 74 57 8B 28 31 FF EB 19";
const REBUILD_BST_AFTER_INSERT_MASK: &str = "89 18 8B 43 18 C7 43 10 00 00 00 00 89 74 24 1C";

// `rebalance_strings`:
// +0xA1: `74 66` (`jz +0x109`) right before `call sort_string_indices`; flipped
// to `EB` (`jmp`) in `Mode::On` so `+0x00` stays untouched for `byond-tracy`.
const REBALANCE_SKIP_OFF: usize = 0xA1;
const REBALANCE_SKIP_MASK: &str = "39 F2 74 66 29 F2 89 F0 C1 FA 02 89 55 C4 E8 ?? ?? ?? ??";

/// `get_string_id + 0x42` stub in `Mode::On`.
/// Entry: `esi = &ptr[0]`.
fn build_get_string_id_lookup_on_stub(
	stubs: &mut StubPage,
	hook: usize,
	hit_addr: usize,
	miss_empty_addr: usize,
	miss_nonempty_addr: usize,
) -> usize {
	//   push ebp; mov ebp, esp; and esp, -16
	//   sub esp, 12; push [esi]             ; arg0 = text (16B aligned)
	//   mov eax, hook; call eax
	//   mov esp, ebp; pop ebp
	//   cmp eax, -2; je +12 (miss_empty)
	//   cmp eax, -1; je +14 (miss_nonempty)
	//   mov ebx, eax; jmp hit_addr
	// miss_empty:
	//   xor ebp, ebp; jmp miss_empty_addr
	// miss_nonempty:
	//   xor ebp, ebp; jmp miss_nonempty_addr
	let hook_addr = (hook as u32).to_le_bytes();
	let start = stubs.push_code(&[
		&[
			0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0, 0x83, 0xEC, 0x0C, 0xFF, 0x36, 0xB8,
		],
		&hook_addr,
		&[
			0xFF, 0xD0, 0x89, 0xEC, 0x5D, 0x83, 0xF8, 0xFE, 0x74, 0x0C, 0x83, 0xF8, 0xFF, 0x74,
			0x0E,
		],
	]);
	let _ = stubs.push(&[&[0x89, 0xC3]], hit_addr);
	let _ = stubs.push(&[&[0x31, 0xED]], miss_empty_addr);
	let _ = stubs.push(&[&[0x31, 0xED]], miss_nonempty_addr);
	start
}

/// `get_string_id + 0x2F7` stub (both `Mode::On` and `Mode::Check`).
/// Entry: `ebx = id`, `esi = entry`.
fn build_get_string_id_insert_stub(
	stubs: &mut StubPage,
	orig_bytes: &[u8; GET_ID_INSERT_LEN],
	hook: usize,
	resume_addr: usize,
) -> usize {
	//   <orig_bytes>                        ; byond_strings[ebx] = esi
	//   push ebp; mov ebp, esp; and esp, -16
	//   sub esp, 8; push esi; push ebx      ; (id, entry), 16B aligned
	//   mov eax, hook; call eax
	//   mov esp, ebp; pop ebp
	//   jmp resume_addr
	let hook_addr = (hook as u32).to_le_bytes();
	stubs.push(
		&[
			orig_bytes,
			&[
				0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0, 0x83, 0xEC, 0x08, 0x56, 0x53, 0xB8,
			],
			&hook_addr,
			&[0xFF, 0xD0, 0x89, 0xEC, 0x5D],
		],
		resume_addr,
	)
}

/// `get_string_id + 0x42` stub in `Mode::Check`.
/// Entry: `esi = &ptr[0]`.
fn build_get_string_id_check_begin_stub(
	stubs: &mut StubPage,
	orig_bytes: &[u8; GET_ID_LOOKUP_LEN],
	hook: usize,
	resume_addr: usize,
) -> usize {
	//   push ebp; mov ebp, esp; and esp, -16
	//   sub esp, 12; push [esi]
	//   mov eax, hook; call eax
	//   mov esp, ebp; pop ebp
	//   <orig_bytes>                        ; mov edx, [len]; mov eax, [table]
	//   jmp resume_addr
	let hook_addr = (hook as u32).to_le_bytes();
	stubs.push(
		&[
			&[
				0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0, 0x83, 0xEC, 0x0C, 0xFF, 0x36, 0xB8,
			],
			&hook_addr,
			&[0xFF, 0xD0, 0x89, 0xEC, 0x5D],
			orig_bytes,
		],
		resume_addr,
	)
}

/// `get_string_id + 0xA4` stub in `Mode::Check`.
/// Entry: `ebx = matched StringEntry*`.
fn build_get_string_id_check_hit_stub(
	stubs: &mut StubPage,
	hook: usize,
	resume_addr: usize,
) -> usize {
	//   mov eax, [ebx+4]                    ; actual_id
	//   push ebp; mov ebp, esp; and esp, -16
	//   sub esp, 8; push ebx; push eax      ; (actual_id, entry), 16B aligned
	//   mov eax, hook; call eax
	//   mov esp, ebp; pop ebp
	//   mov ebx, [ebx+4]                    ; stock instruction from +0xA8
	//   jmp resume_addr                     ; +0xAB
	let hook_addr = (hook as u32).to_le_bytes();
	stubs.push(
		&[
			&[
				0x8B, 0x43, 0x04, 0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0, 0x83, 0xEC, 0x08, 0x53, 0x50,
				0xB8,
			],
			&hook_addr,
			&[0xFF, 0xD0, 0x89, 0xEC, 0x5D, 0x8B, 0x5B, 0x04],
		],
		resume_addr,
	)
}

/// `string_release + 0x36` stub in `Mode::On`.
/// Entry: `[esp+0x0C] = id`, `esi = entry`.
fn build_string_release_on_stub(stubs: &mut StubPage, hook: usize, cleanup_addr: usize) -> usize {
	//   mov eax, [esp+0x0C]                 ; id (before altering esp)
	//   push ebp; mov ebp, esp; and esp, -16
	//   sub esp, 8; push esi; push eax      ; (id, entry), 16B aligned
	//   mov eax, hook; call eax
	//   mov esp, ebp; pop ebp
	//   mov ebx, esi                        ; +0xEC cleanup expects ebx = entry
	//   jmp cleanup_addr
	let hook_addr = (hook as u32).to_le_bytes();
	stubs.push(
		&[
			&[
				0x8B, 0x44, 0x24, 0x0C, 0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0, 0x83, 0xEC, 0x08, 0x56,
				0x50, 0xB8,
			],
			&hook_addr,
			&[0xFF, 0xD0, 0x89, 0xEC, 0x5D, 0x89, 0xF3],
		],
		cleanup_addr,
	)
}

/// `string_release + 0x36` stub in `Mode::Check`.
/// Entry: `[esp+0x0C] = id`, `esi = entry`.
fn build_string_release_check_stub(
	stubs: &mut StubPage,
	orig_bytes: &[u8; RELEASE_PATCH_LEN],
	hook: usize,
	resume_addr: usize,
) -> usize {
	let hook_addr = (hook as u32).to_le_bytes();
	stubs.push(
		&[
			&[
				0x8B, 0x44, 0x24, 0x0C, 0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0, 0x83, 0xEC, 0x08, 0x56,
				0x50, 0xB8,
			],
			&hook_addr,
			&[0xFF, 0xD0, 0x89, 0xEC, 0x5D],
			orig_bytes,
		],
		resume_addr,
	)
}

/// Installs the hash-table replacement for BYOND's string BST.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_STRING_HASH")?;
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

	ctx.checked_byond("string_hash")?;

	let byond_strings = ctx.resolve(CATALOG, "byond_strings")?;
	let byond_strings_len = (byond_strings as isize + COUNT_DELTA) as usize;
	let get_string_id = ctx.resolve(AUXTOOLS_CATALOG, "get_string_id")?;
	let string_find_id = ctx.resolve(SPEEDUPS_CATALOG, "string_find_id")?;
	let string_release = ctx.resolve(RECORDER_CATALOG, "string_release")?;
	let rebuild_string_bst = ctx.resolve(SPEEDUPS_CATALOG, "rebuild_string_bst")?;
	let rebalance_strings = ctx.resolve(TRACY_CATALOG, "rebalance_strings")?;

	// Verify every patch and jump site before writing anything.
	expect_mask(
		get_string_id + 0x3E,
		GET_ID_LOOKUP_MASK,
		"get_string_id lookup site",
	)?;
	expect_mask(
		get_string_id + 0x84,
		GET_ID_HIT_MASK,
		"get_string_id hit site",
	)?;
	expect_mask(
		get_string_id + GET_ID_MISS_EMPTY_OFF,
		GET_ID_MISS_EMPTY_MASK,
		"get_string_id empty miss path",
	)?;
	expect_mask(
		get_string_id + 0x26B,
		GET_ID_LINK_MASK,
		"get_string_id BST link guard",
	)?;
	expect_mask(
		get_string_id + 0x2F4,
		GET_ID_INSERT_MASK,
		"get_string_id table store",
	)?;
	expect_mask(
		get_string_id + GET_ID_MISS_NONEMPTY_OFF,
		GET_ID_MISS_NONEMPTY_MASK,
		"get_string_id non-empty miss path",
	)?;
	expect_mask(string_find_id, FIND_ID_ENTRY_MASK, "string_find_id entry")?;
	expect_mask(
		string_release + RELEASE_PATCH_OFF,
		RELEASE_PATCH_MASK,
		"string_release BST search",
	)?;
	expect_mask(
		string_release + RELEASE_CLEANUP_OFF,
		RELEASE_CLEANUP_MASK,
		"string_release cleanup path",
	)?;
	expect_mask(
		rebuild_string_bst,
		REBUILD_BST_ENTRY_MASK,
		"rebuild_string_bst entry",
	)?;
	expect_mask(
		rebuild_string_bst + 0x30,
		REBUILD_BST_INSERT_MASK,
		"rebuild_string_bst BST insert",
	)?;
	expect_mask(
		rebuild_string_bst + 0xA0,
		REBUILD_BST_AFTER_INSERT_MASK,
		"rebuild_string_bst post-insert",
	)?;
	if selected == Mode::On {
		expect_mask(
			rebalance_strings + 0x9F,
			REBALANCE_SKIP_MASK,
			"rebalance_strings sort branch",
		)?;
	}

	// Cross-check the global operands extracted from the verified code.
	let rebuild_len_op = operand(rebuild_string_bst + 2);
	if rebuild_len_op != byond_strings_len {
		return Err(format!(
			"string_hash: rebuild_string_bst len operand {rebuild_len_op:#x} != byond_strings_len \
			 {byond_strings_len:#x}"
		));
	}
	let string_rebuild_in_progress = operand(rebuild_string_bst + 8);

	ctx.pin_library()?;

	let _ = GLOBALS.set(Globals {
		mode: selected,
		byond_strings,
		byond_strings_len,
		string_rebuild_in_progress,
	});

	let mut orig_lookup_bytes = [0u8; GET_ID_LOOKUP_LEN];
	orig_lookup_bytes.copy_from_slice(live(get_string_id + GET_ID_LOOKUP_OFF, GET_ID_LOOKUP_LEN));
	let mut orig_insert_bytes = [0u8; GET_ID_INSERT_LEN];
	orig_insert_bytes.copy_from_slice(live(get_string_id + GET_ID_INSERT_OFF, GET_ID_INSERT_LEN));
	let mut orig_release_bytes = [0u8; RELEASE_PATCH_LEN];
	orig_release_bytes.copy_from_slice(live(string_release + RELEASE_PATCH_OFF, RELEASE_PATCH_LEN));

	let mut stubs = StubPage::new()?;
	let (lookup_stub, insert_stub, check_hit_stub, release_stub) = match selected {
		Mode::On => {
			let lookup = build_get_string_id_lookup_on_stub(
				&mut stubs,
				hook_get_string_id_lookup_on as *const () as usize,
				get_string_id + GET_ID_HIT_RETURN_OFF,
				get_string_id + GET_ID_MISS_EMPTY_OFF,
				get_string_id + GET_ID_MISS_NONEMPTY_OFF,
			);
			let insert = build_get_string_id_insert_stub(
				&mut stubs,
				&orig_insert_bytes,
				hook_get_string_id_insert_on as *const () as usize,
				get_string_id + GET_ID_INSERT_RESUME_OFF,
			);
			let release = build_string_release_on_stub(
				&mut stubs,
				hook_string_release as *const () as usize,
				string_release + RELEASE_CLEANUP_OFF,
			);
			(lookup, insert, None, release)
		}
		Mode::Check => {
			let lookup = build_get_string_id_check_begin_stub(
				&mut stubs,
				&orig_lookup_bytes,
				hook_get_string_id_check_begin as *const () as usize,
				get_string_id + GET_ID_LOOKUP_RESUME_OFF,
			);
			let hit = build_get_string_id_check_hit_stub(
				&mut stubs,
				hook_get_string_id_check_hit as *const () as usize,
				get_string_id + GET_ID_HIT_RETURN_OFF,
			);
			let insert = build_get_string_id_insert_stub(
				&mut stubs,
				&orig_insert_bytes,
				hook_get_string_id_check_insert as *const () as usize,
				get_string_id + GET_ID_INSERT_RESUME_OFF,
			);
			let release = build_string_release_check_stub(
				&mut stubs,
				&orig_release_bytes,
				hook_string_release as *const () as usize,
				string_release + RELEASE_RESUME_OFF,
			);
			(lookup, insert, Some(hit), release)
		}
		Mode::Off => unreachable!(),
	};
	stubs.finish()?;

	// Seed every string already loaded before `byond_speedups_init` ran.
	{
		let mut state = STATE.lock();
		// SAFETY: `byond_strings` and `byond_strings_len` verified above.
		unsafe {
			let table = read::<usize>(byond_strings) as *const *const StringEntry;
			let len = read::<u32>(byond_strings_len);
			state.seed_from_table(table, len);
		}
	}

	// Install detours and code patches.
	detour(
		string_find_id,
		hook_string_find_id as *const () as usize,
		&ORIG_STRING_FIND_ID,
		"string_find_id",
	)?;
	detour(
		rebuild_string_bst,
		hook_rebuild_string_bst as *const () as usize,
		&ORIG_REBUILD_STRING_BST,
		"rebuild_string_bst",
	)?;
	if selected == Mode::On {
		// Skip the per-string BST walk inside `rebuild_string_bst` (+0x41 ->
		// +0xA2).
		write_code(rebuild_string_bst + REBUILD_BST_INSERT_OFF, &[
			0xEB, 0x5F, 0x90, 0x90, 0x90, 0x90,
		])?;
		// Skip `sort_string_indices` + `string_bst_build_balanced` in
		// `rebalance_strings`.
		write_code(rebalance_strings + REBALANCE_SKIP_OFF, &[0xEB])?;
	}
	write_rel32_branch(
		string_release + RELEASE_PATCH_OFF,
		JMP,
		release_stub,
		RELEASE_PATCH_LEN,
	)?;
	write_rel32_branch(
		get_string_id + GET_ID_INSERT_OFF,
		JMP,
		insert_stub,
		GET_ID_INSERT_LEN,
	)?;
	if let Some(hit_stub) = check_hit_stub {
		write_rel32_branch(
			get_string_id + GET_ID_CHECK_HIT_OFF,
			JMP,
			hit_stub,
			GET_ID_CHECK_HIT_LEN,
		)?;
		// Point `jz +0xA8` (`74 20`) at our 7-byte patch at `+0xA4` (`74 1C`).
		write_code(get_string_id + GET_ID_HIT_JZ_OFF, &[0x74, 0x1C])?;
	}
	write_rel32_branch(
		get_string_id + GET_ID_LOOKUP_OFF,
		JMP,
		lookup_stub,
		GET_ID_LOOKUP_LEN,
	)?;

	INSTALLED.store(1, Relaxed);
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::patches::string_hash::{LOOKUP_MISS_EMPTY, LOOKUP_MISS_NONEMPTY};
	use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic};
	use std::{
		arch::naked_asm,
		sync::atomic::{AtomicU32, Ordering::Relaxed},
	};

	static SEEN_A: AtomicU32 = AtomicU32::new(0);
	static SEEN_B: AtomicU32 = AtomicU32::new(0);
	static RETURN_VAL: AtomicU32 = AtomicU32::new(0);

	#[unsafe(naked)]
	unsafe extern "C" fn aligned_probe_1(_a: u32) -> u32 {
		// Callee enters with `esp % 16 == 12`, so `sub esp, 0x1c` lands on a
		// 16-byte boundary for `movaps`.
		naked_asm!(
			"sub esp, 0x1c",
			"movaps [esp], xmm0",
			"mov eax, [esp + 0x20]",
			"mov [{seen_a}], eax",
			"mov eax, [{ret}]",
			"add esp, 0x1c",
			"ret",
			seen_a = sym SEEN_A,
			ret = sym RETURN_VAL,
		);
	}

	#[unsafe(naked)]
	unsafe extern "C" fn aligned_probe_2(_a: u32, _b: u32) {
		naked_asm!(
			"sub esp, 0x1c",
			"movaps [esp], xmm0",
			"mov eax, [esp + 0x20]",
			"mov [{seen_a}], eax",
			"mov eax, [esp + 0x24]",
			"mov [{seen_b}], eax",
			"add esp, 0x1c",
			"ret",
			seen_a = sym SEEN_A,
			seen_b = sym SEEN_B,
		);
	}

	#[unsafe(naked)]
	unsafe extern "C" fn fake_hit_target() {
		// Encode (1 << 24) | (ebx & 0xFFFFFF) in eax and return through frame.
		naked_asm!("mov eax, ebx", "or eax, 0x01000000", "ret");
	}

	#[unsafe(naked)]
	unsafe extern "C" fn fake_miss_empty_target() {
		// Verify ebp == 0, return 0x02000000 (or 0xDEAD if ebp != 0).
		naked_asm!(
			"test ebp, ebp",
			"jnz 2f",
			"mov eax, 0x02000000",
			"ret",
			"2:",
			"mov eax, 0x0000DEAD",
			"ret",
		);
	}

	#[unsafe(naked)]
	unsafe extern "C" fn fake_miss_nonempty_target() {
		naked_asm!(
			"test ebp, ebp",
			"jnz 2f",
			"mov eax, 0x03000000",
			"ret",
			"2:",
			"mov eax, 0x0000DEAD",
			"ret",
		);
	}

	#[unsafe(naked)]
	unsafe extern "C" fn fake_release_cleanup_target() {
		// Verify ebx == esi (entry pointer) and return ebx in eax.
		naked_asm!("mov eax, ebx", "ret");
	}

	#[unsafe(naked)]
	unsafe extern "C" fn run_lookup_on(_stub: usize, _esi_ptr: usize) -> u32 {
		naked_asm!(
			"push ebp",
			"push esi",
			"push ebx",
			"mov eax, [esp + 16]",
			"mov esi, [esp + 20]",
			// Deliberately set non-zero ebp to verify miss paths zero it.
			"mov ebp, 0x12345678",
			// Deliberately misalign stack by 4 to verify stub aligns esp.
			"sub esp, 4",
			"call eax",
			"add esp, 4",
			"pop ebx",
			"pop esi",
			"pop ebp",
			"ret",
		);
	}

	#[unsafe(naked)]
	unsafe extern "C" fn run_release_on(_stub: usize, _id: u32, _entry: usize) -> u32 {
		naked_asm!(
			"push ebp",
			"push esi",
			"push ebx",
			"mov eax, [esp + 16]",
			"mov ecx, [esp + 20]",
			"mov esi, [esp + 24]",
			"mov ebx, 0xBAD0BEEF",
			// Place `id` at `[esp + 0x0C]` once the call pushes the return
			// address, matching `string_release + 0x36`.
			"sub esp, 16",
			"call 2f",
			"add esp, 16",
			"pop ebx",
			"pop esi",
			"pop ebp",
			"ret",
			"2:",
			"mov [esp + 0x0C], ecx",
			"jmp eax",
		);
	}

	fn decode_all(bytes: &[u8], ip: usize) -> Vec<iced_x86::Instruction> {
		let mut dec = Decoder::with_ip(32, bytes, ip as u64, DecoderOptions::NONE);
		let mut out = Vec::new();
		while dec.can_decode() {
			let insn = dec.decode();
			assert_ne!(insn.code(), Code::INVALID, "invalid instruction in stub");
			out.push(insn);
		}
		out
	}

	#[test]
	fn lookup_on_stub_decodes_and_dispatches_all_three_paths() {
		let mut stubs = StubPage::new().expect("stub page");
		let start = build_get_string_id_lookup_on_stub(
			&mut stubs,
			aligned_probe_1 as *const () as usize,
			fake_hit_target as *const () as usize,
			fake_miss_empty_target as *const () as usize,
			fake_miss_nonempty_target as *const () as usize,
		);
		let insns = decode_all(stubs.bytes(), start);
		let jmps: Vec<u64> = insns
			.iter()
			.filter(|i| i.mnemonic() == Mnemonic::Jmp)
			.map(|i| i.near_branch_target())
			.collect();
		assert_eq!(jmps, vec![
			fake_hit_target as *const () as u64,
			fake_miss_empty_target as *const () as u64,
			fake_miss_nonempty_target as *const () as u64,
		]);
		// Verify both short `je` branches land on the two `xor ebp, ebp`
		// blocks.
		let xors: Vec<u64> = insns
			.iter()
			.filter(|i| i.mnemonic() == Mnemonic::Xor)
			.map(|i| i.ip())
			.collect();
		let jes: Vec<u64> = insns
			.iter()
			.filter(|i| i.mnemonic() == Mnemonic::Je)
			.map(|i| i.near_branch_target())
			.collect();
		assert_eq!(jes, xors);

		stubs.finish().expect("make stub executable");

		let fake_text: u32 = 0xCAFE_1234;
		let esi_ptr = (&raw const fake_text) as usize;

		// Hit -> returns 0x0100_0000 | id
		SEEN_A.store(0, Relaxed);
		RETURN_VAL.store(42, Relaxed);
		assert_eq!(unsafe { run_lookup_on(start, esi_ptr) }, 0x0100_002A);
		assert_eq!(SEEN_A.load(Relaxed), fake_text);

		// Miss empty -> zeroes ebp, jumps to empty path
		RETURN_VAL.store(LOOKUP_MISS_EMPTY, Relaxed);
		assert_eq!(unsafe { run_lookup_on(start, esi_ptr) }, 0x0200_0000);

		// Miss non-empty -> zeroes ebp, jumps to non-empty path
		RETURN_VAL.store(LOOKUP_MISS_NONEMPTY, Relaxed);
		assert_eq!(unsafe { run_lookup_on(start, esi_ptr) }, 0x0300_0000);
	}

	#[test]
	fn release_on_stub_passes_id_and_entry_and_sets_ebx() {
		let mut stubs = StubPage::new().expect("stub page");
		let start = build_string_release_on_stub(
			&mut stubs,
			aligned_probe_2 as *const () as usize,
			fake_release_cleanup_target as *const () as usize,
		);
		let insns = decode_all(stubs.bytes(), start);
		assert_eq!(
			insns.last().expect("trailing jmp").near_branch_target(),
			fake_release_cleanup_target as *const () as u64
		);
		stubs.finish().expect("make stub executable");

		SEEN_A.store(0, Relaxed);
		SEEN_B.store(0, Relaxed);
		let ebx_out = unsafe { run_release_on(start, 777, 0x00AA_BBCC) };
		assert_eq!(SEEN_A.load(Relaxed), 777);
		assert_eq!(SEEN_B.load(Relaxed), 0x00AA_BBCC);
		assert_eq!(ebx_out, 0x00AA_BBCC);
	}

	#[test]
	fn check_and_insert_stubs_decode_cleanly() {
		let orig_lookup = [
			0x8B, 0x15, 0x6C, 0x80, 0x7F, 0x00, 0xA1, 0x70, 0x80, 0x7F, 0x00,
		];
		let orig_insert = [0xA1, 0x70, 0x80, 0x7F, 0x00, 0x89, 0x34, 0x98];
		let orig_release = [
			0x8B, 0x15, 0x6C, 0x80, 0x7F, 0x00, 0xA1, 0x70, 0x80, 0x7F, 0x00,
		];

		let mut stubs = StubPage::new().expect("stub page");
		let s0 = build_get_string_id_check_begin_stub(&mut stubs, &orig_lookup, 0x1111, 0x2222);
		let _ = build_get_string_id_check_hit_stub(&mut stubs, 0x3333, 0x4444);
		let _ = build_get_string_id_insert_stub(&mut stubs, &orig_insert, 0x5555, 0x6666);
		let _ = build_string_release_check_stub(&mut stubs, &orig_release, 0x7777, 0x8888);

		let insns = decode_all(stubs.bytes(), s0);
		let jmps: Vec<u64> = insns
			.iter()
			.filter(|i| i.mnemonic() == Mnemonic::Jmp)
			.map(|i| i.near_branch_target())
			.collect();
		assert_eq!(jmps, vec![0x2222, 0x4444, 0x6666, 0x8888]);
	}
}
