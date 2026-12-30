// SPDX-License-Identifier: MPL-2.0

//! Hook installation for `BYOND_SPEEDUPS_TEXT_CI` (516.1687 and 516.1694
//! Linux).

use super::{
	GLOBALS, GetStringEntryFn, Globals, INSTALLED, MODE_TAG, ORIG_FINDTEXT, ORIG_REPLACETEXT,
	Utf8CaseInplaceFn, findtext_shim, hook_lowertext, hook_uppertext, replacetext_shim,
};
use crate::code::{
	self, InstallCtx, Mode, branch_target, expect_mask, rel32, rel32_target, write_code,
};
use byond_catalog::linux::{AUXTOOLS_CATALOG, SPEEDUPS_CATALOG};
use fearless_simd::Level;
use retour::RawDetour;
use std::{mem, sync::atomic::Ordering::Relaxed};

const FINDTEXT_ENTRY_MASK: &str = "55 57 89 CF 56 53 89 C3 83 EC 48 8B 44 24 64 8B 74 24 68";
const REPLACETEXT_ENTRY_MASK: &str = "55 89 E5 57 56 53 89 CB 81 EC C8 00 00 00";

struct CaseSiteLayout {
	site_len: usize,
	stock_mask: &'static str,
	utf8_branch_mask: &'static str,
	join_mask: &'static str,
	join_from_utf8_branch: bool,
	join_offset: usize,
}

/// 94 bytes at `uppertext_site` (`0x3994AD`..`0x39950B`) and `lowertext_site`
/// (`0x39A024`..`0x39A082`) on 1687: `strdup`, UTF-8 branch `je`, then
/// `islower/isupper` + `toupper/tolower` loop ending in `jmp` to `sub_2E2AC0`.
const LAYOUT_1687: CaseSiteLayout = CaseSiteLayout {
	site_len: 94,
	stock_mask: "\
83 EC 0C 50 E8 ?? ?? ?? ?? 83 C4 10 80 7F 1C 02 89 85 48 FB FF FF 0F 84 ?? ?? ?? ?? 89 C6 0F B6 00 \
	             84 C0 0F 84 ?? ?? ?? ?? 83 EC 0C 0F BE D8 53 E8 ?? ?? ?? ?? 83 C4 10 85 C0 0F 84 \
	             ?? ?? ?? ?? 83 EC 0C 83 C6 01 53 E8 ?? ?? ?? ?? 83 C4 10 88 46 FF 0F B6 06 84 C0 \
	             75 D0 E9 ?? ?? ?? ??",
	utf8_branch_mask: "83 EC 0C FF B5 48 FB FF FF E8 ?? ?? ?? ?? 83 C4 10",
	join_mask: "8D BD 70 FB FF FF 6A 06 50 57 E8 ?? ?? ?? ?? F3 0F 7E 85 70 FB FF FF",
	join_from_utf8_branch: true,
	join_offset: 0x27,
};

/// 81 bytes at `uppertext_site` (`0x3A330A`..`0x3A335B`) and `lowertext_site`
/// (`0x3A3428`..`0x3A3479`) on 1694: `strdup`, UTF-8 branch `je`, then
/// `islower/isupper` + `toupper/tolower` loop falling straight into intern.
const LAYOUT_1694: CaseSiteLayout = CaseSiteLayout {
	site_len: 81,
	stock_mask: "\
83 EC 0C 50 E8 ?? ?? ?? ?? 83 C4 10 80 7F 1C 02 89 85 18 FB FF FF 0F 84 ?? ?? 00 00 89 C6 0F B6 00 \
	             84 C0 74 2C 83 EC 0C 0F BE D8 53 E8 ?? ?? ?? ?? 83 C4 10 85 C0 74 55 83 EC 0C 83 \
	             C6 01 53 E8 ?? ?? ?? ?? 83 C4 10 88 46 FF 0F B6 06 84 C0 75 D4",
	utf8_branch_mask: "83 EC 0C FF B5 18 FB FF FF E8 ?? ?? ?? ?? 83 C4 10",
	join_mask: "8D BD 40 FB FF FF 6A 06 50 57 E8 ?? ?? ?? ?? F3 0F 7E 85 40 FB FF FF",
	join_from_utf8_branch: false,
	join_offset: 0x67,
};

fn case_site_layout(build: u32) -> &'static CaseSiteLayout {
	match build {
		1687 => &LAYOUT_1687,
		1694 => &LAYOUT_1694,
		_ => unreachable!("checked_byond already gated the build"),
	}
}

/// Builds the replacement for `uppertext_site` / `lowertext_site`.
/// Entry state: `esp = orig_esp` (16-byte aligned), `edi = StringEntry*`.
/// Exit state at `join_target`: `esp = orig_esp - 4`, `eax = new_string_id`.
fn build_case_site_patch(
	site: usize,
	hook_target: usize,
	join_target: usize,
	site_len: usize,
) -> Vec<u8> {
	let call_disp = rel32(site + 4, hook_target);
	let jmp_disp = rel32(site + 12, join_target);
	let mut code = vec![0xCCu8; site_len];
	#[rustfmt::skip]
	let head: [u8; 17] = [
		0x83, 0xEC, 0x0C,                                     // sub esp, 0Ch
		0x57,                                                 // push edi (16B aligned)
		0xE8, call_disp[0], call_disp[1], call_disp[2], call_disp[3], // call hook_{upper,lower}text
		0x83, 0xC4, 0x0C,                                     // add esp, 0Ch (esp = orig - 4)
		0xE9, jmp_disp[0], jmp_disp[1], jmp_disp[2], jmp_disp[3],     // jmp join_target
	];
	code[..17].copy_from_slice(&head);
	code
}

/// `BYOND_SPEEDUPS_TEXT_CI` (`on` / `check` / `off`, default `on`).
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let mode = code::mode("BYOND_SPEEDUPS_TEXT_CI")?;
	MODE_TAG.store(
		match mode {
			Mode::Off => 0,
			Mode::On => 1,
			Mode::Check => 2,
		},
		Relaxed,
	);
	if mode == Mode::Off {
		return Ok(());
	}
	let (module, build) = ctx.checked_byond("text_ci")?;

	let findtext_addr = ctx.resolve(SPEEDUPS_CATALOG, "findtext_impl")?;
	let dm_format_version_addr = code::resolve_with(
		module,
		build,
		SPEEDUPS_CATALOG,
		"findtext_dm_format_version",
		|dep| (dep == "findtext_impl").then_some(findtext_addr),
	)?;
	let replacetext_addr = ctx.resolve(SPEEDUPS_CATALOG, "replacetext_impl")?;
	let uppertext_site = ctx.resolve(SPEEDUPS_CATALOG, "uppertext_site")?;
	let lowertext_site = ctx.resolve(SPEEDUPS_CATALOG, "lowertext_site")?;
	let get_string_table_entry_addr = ctx.resolve(AUXTOOLS_CATALOG, "get_string_table_entry")?;
	let get_string_id_addr = ctx.resolve(AUXTOOLS_CATALOG, "get_string_id")?;

	let layout = case_site_layout(build);

	expect_mask(findtext_addr, FINDTEXT_ENTRY_MASK, "findtext_impl entry")?;
	expect_mask(
		replacetext_addr,
		REPLACETEXT_ENTRY_MASK,
		"replacetext_impl entry",
	)?;
	expect_mask(uppertext_site, layout.stock_mask, "uppertext_site")?;
	expect_mask(lowertext_site, layout.stock_mask, "lowertext_site")?;

	let upper_utf8_branch = branch_target(uppertext_site + 0x16);
	let lower_utf8_branch = branch_target(lowertext_site + 0x16);
	expect_mask(
		upper_utf8_branch,
		layout.utf8_branch_mask,
		"uppertext utf8 branch",
	)?;
	expect_mask(
		lower_utf8_branch,
		layout.utf8_branch_mask,
		"lowertext utf8 branch",
	)?;

	let upper_join = if layout.join_from_utf8_branch {
		upper_utf8_branch + layout.join_offset
	} else {
		uppertext_site + layout.join_offset
	};
	let lower_join = if layout.join_from_utf8_branch {
		lower_utf8_branch + layout.join_offset
	} else {
		lowertext_site + layout.join_offset
	};
	expect_mask(upper_join, layout.join_mask, "uppertext join")?;
	expect_mask(lower_join, layout.join_mask, "lowertext join")?;

	let utf8_to_upper_addr = rel32_target(upper_utf8_branch + 9);
	let utf8_to_lower_addr = rel32_target(lower_utf8_branch + 9);

	let upper_patch = build_case_site_patch(
		uppertext_site,
		hook_uppertext as *const () as usize,
		upper_join,
		layout.site_len,
	);
	let lower_patch = build_case_site_patch(
		lowertext_site,
		hook_lowertext as *const () as usize,
		lower_join,
		layout.site_len,
	);

	ctx.pin_library()?;

	// SAFETY: every address was resolved from verified 516.1687 recipes and
	// checked with `expect_mask` above.
	let globals = unsafe {
		Globals {
			mode,
			level: Level::new(),
			dm_format_version_addr,
			get_string_table_entry: mem::transmute::<usize, GetStringEntryFn>(
				get_string_table_entry_addr,
			),
			get_string_id: get_string_id_addr,
			utf8_to_upper: mem::transmute::<usize, Utf8CaseInplaceFn>(utf8_to_upper_addr),
			utf8_to_lower: mem::transmute::<usize, Utf8CaseInplaceFn>(utf8_to_lower_addr),
		}
	};
	let _ = GLOBALS.set(globals);

	// SAFETY: prologues matched; library is pinned for process lifetime.
	unsafe {
		let d1 = RawDetour::new(findtext_addr as *const (), findtext_shim as *const ())
			.map_err(|e| format!("text_ci: findtext_impl detour failed: {e}"))?;
		ORIG_FINDTEXT.store(d1.trampoline() as *const () as usize, Relaxed);
		d1.enable()
			.map_err(|e| format!("text_ci: findtext_impl enable failed: {e}"))?;
		mem::forget(d1);

		let d2 = RawDetour::new(replacetext_addr as *const (), replacetext_shim as *const ())
			.map_err(|e| format!("text_ci: replacetext_impl detour failed: {e}"))?;
		ORIG_REPLACETEXT.store(d2.trampoline() as *const () as usize, Relaxed);
		d2.enable()
			.map_err(|e| format!("text_ci: replacetext_impl enable failed: {e}"))?;
		mem::forget(d2);
	}

	write_code(uppertext_site, &upper_patch)?;
	write_code(lowertext_site, &lower_patch)?;

	INSTALLED.store(1, Relaxed);
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::build_case_site_patch;
	use iced_x86::{Decoder, DecoderOptions, Mnemonic};

	#[test]
	fn case_site_patch_decodes_cleanly() {
		let site = 0x1039_94ADusize;
		let hook = 0x1080_1234usize;
		let join = 0x103A_0E26usize;
		for site_len in [94, 81] {
			let bytes = build_case_site_patch(site, hook, join, site_len);
			assert_eq!(bytes.len(), site_len);
			let mut dec = Decoder::with_ip(32, &bytes[..17], site as u64, DecoderOptions::NONE);
			let mut insns = Vec::new();
			while dec.can_decode() {
				insns.push(dec.decode());
			}
			assert_eq!(insns.len(), 5);
			assert_eq!(insns[0].mnemonic(), Mnemonic::Sub);
			assert_eq!(insns[0].immediate8to32(), 0x0C);
			assert_eq!(insns[1].mnemonic(), Mnemonic::Push);
			assert_eq!(insns[2].mnemonic(), Mnemonic::Call);
			assert_eq!(insns[2].near_branch32(), hook as u32);
			assert_eq!(insns[3].mnemonic(), Mnemonic::Add);
			assert_eq!(insns[3].immediate8to32(), 0x0C);
			assert_eq!(insns[4].mnemonic(), Mnemonic::Jmp);
			assert_eq!(insns[4].near_branch32(), join as u32);
		}
	}
}
