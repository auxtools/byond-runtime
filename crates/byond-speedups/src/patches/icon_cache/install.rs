// SPDX-License-Identifier: MPL-2.0

//! Hook installation for `BYOND_SPEEDUPS_ICON_CACHE` (516.1687 and 516.1694
//! Linux).

use super::{
	BUDGET_BYTES, DEFAULT_BUDGET_MB, GLOBALS, Globals, INSTALLED, IconContextCheckFn,
	IconContextFileFn, IconContextFreeFileFn, IconDecRefFn, MAX_BUDGET_MB, MIN_BUDGET_MB, MODE_TAG,
	ORIG_ICON_MANAGER_CLEAR, hook_icon_manager_clear, hook_server_icon_context_check,
	hook_server_icon_context_save,
};
use crate::{
	byond,
	code::{InstallCtx, Mode, detour, expect_mask, mode},
	config,
	patches::{
		icon_blend::{GraphicSortFn, IconCopyCtorFn, IconDtorFn},
		icon_extract::OpNewFn,
		icon_rsc::{IconDefaultCtorFn, ReadIconFn},
	},
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use byond_scan::Module;
use std::{ffi::CStr, mem, ptr, sync::atomic::Ordering::Relaxed};

/// `ServerIconContext::Check`: `mov eax, [esp+8]; mov [esp+4], eax; jmp
/// icon_manager_check_cache`.
const SERVER_ICON_CONTEXT_CHECK_MASK: &str = "8B 44 24 08 89 44 24 04 E9 ?? ?? ?? ??";

/// `ServerIconContext::File` prologue through `RscManager::Lookup`.
const SERVER_ICON_CONTEXT_FILE_MASK: &str = "53 83 EC 1C 8D 44 24 10 50 A1 ?? ?? ?? ?? FF 74 24 \
                                             2C FF 70 0C E8 ?? ?? ?? ?? 83 C4 10 85 C0 74";

/// `IconManager::Clear` prologue through its first two List 1 cleanup calls.
const ICON_MANAGER_CLEAR_MASK: &str = "57 56 53 8B 5C 24 10 8B 73 20 39 DE 74 59 85 F6 75 06 EB \
                                       FE 8D 74 26 00 83 EC 04 56 E8 ?? ?? ?? ?? 83 EC 04 56 E8 \
                                       ?? ?? ?? ?? 8B 46 18 83 C4 10";

const VTABLE_CHECK_SLOT: usize = 2;
const VTABLE_FILE_SLOT: usize = 3;
const VTABLE_FREE_FILE_SLOT: usize = 4;
const VTABLE_SAVE_SLOT: usize = 5;

fn find_export(module: &Module, symbol: &CStr, label: &str) -> Result<usize, String> {
	module
		.find_export(symbol)
		.ok_or_else(|| format!("icon_cache: {label} export not found"))
}

fn find_cxx_op_new() -> Result<usize, String> {
	let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"_Znwj".as_ptr()) };
	if ptr.is_null() {
		return Err("icon_cache: missing dynamic symbol _Znwj".to_owned());
	}
	Ok(ptr as usize)
}

fn write_vtable_slot(vtable: usize, slot: usize, value: usize) -> Result<(), String> {
	let addr = vtable + slot * mem::size_of::<usize>();
	// SAFETY: `vtable` is `ServerIconContext`'s verified 6-slot vtable in
	// `libbyond.so`'s `.rodata`. `protect_with_handle` temporarily makes the
	// slot writable and restores original protection on drop.
	unsafe {
		let _guard = region::protect_with_handle(
			addr as *const u8,
			mem::size_of::<usize>(),
			region::Protection::READ_WRITE,
		)
		.map_err(|err| format!("icon_cache: could not make vtable slot {slot} writable: {err}"))?;
		ptr::write(addr as *mut usize, value);
	}
	Ok(())
}

/// `BYOND_SPEEDUPS_ICON_CACHE` (`on` / `check` / `off`, default `on`) and
/// `BYOND_SPEEDUPS_ICON_CACHE_MB` (default `96`, range `1..=512`).
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_ICON_CACHE")?;
	MODE_TAG.store(
		match selected {
			Mode::Off => 0,
			Mode::On => 1,
			Mode::Check => 2,
		},
		Relaxed,
	);
	let budget_mb = config::icon_cache_mb(DEFAULT_BUDGET_MB, MIN_BUDGET_MB, MAX_BUDGET_MB)?;
	if selected == Mode::Off {
		return Ok(());
	}

	let budget_bytes = (budget_mb as usize) * 1024 * 1024;
	let (module, _) = ctx.checked_byond("icon_cache")?;
	let vtable = ctx.resolve(SPEEDUPS_CATALOG, "server_icon_context_vtable")?;
	let icon_manager_clear = ctx.resolve(SPEEDUPS_CATALOG, "icon_manager_clear")?;
	expect_mask(
		icon_manager_clear,
		ICON_MANAGER_CLEAR_MASK,
		"icon_manager_clear",
	)?;

	let base_free_file = find_export(
		module,
		c"_ZN11IconContext8FreeFileEP8_IO_FILE",
		"IconContext::FreeFile",
	)?;
	let base_save = find_export(
		module,
		c"_ZN11IconContext4SaveEmP6DMIcon",
		"IconContext::Save",
	)?;

	// SAFETY: `vtable` is the verified 6-slot `ServerIconContext` vtable.
	let orig_check = unsafe { byond::read::<usize>(vtable + VTABLE_CHECK_SLOT * 4) };
	let orig_file = unsafe { byond::read::<usize>(vtable + VTABLE_FILE_SLOT * 4) };
	let orig_free_file = unsafe { byond::read::<usize>(vtable + VTABLE_FREE_FILE_SLOT * 4) };
	let orig_save = unsafe { byond::read::<usize>(vtable + VTABLE_SAVE_SLOT * 4) };

	expect_mask(
		orig_check,
		SERVER_ICON_CONTEXT_CHECK_MASK,
		"ServerIconContext::Check",
	)?;
	expect_mask(
		orig_file,
		SERVER_ICON_CONTEXT_FILE_MASK,
		"ServerIconContext::File",
	)?;
	if orig_free_file != base_free_file {
		return Err(format!(
			"icon_cache: ServerIconContext::FreeFile slot {orig_free_file:#x} != \
			 IconContext::FreeFile {base_free_file:#x}"
		));
	}
	if orig_save != base_save {
		return Err(format!(
			"icon_cache: ServerIconContext::Save slot {orig_save:#x} is not stock \
			 IconContext::Save {base_save:#x} (already patched by something else?)"
		));
	}

	let op_new = find_cxx_op_new()?;
	let icon_copy_ctor = find_export(
		module,
		c"_ZN6DMIconC1ERKS_",
		"DMIcon::DMIcon(const DMIcon&)",
	)?;
	let icon_dec_ref = find_export(module, c"_ZN6DMIcon6DecRefEv", "DMIcon::DecRef")?;
	let icon_default_ctor = find_export(module, c"_ZN6DMIconC2Ev", "DMIcon::DMIcon()")?;
	let icon_dtor = find_export(module, c"_ZN6DMIconD2Ev", "DMIcon::~DMIcon")?;
	let graphic_sort = find_export(module, c"_ZN9DMGraphic4sortEv", "DMGraphic::sort")?;
	let read_icon = find_export(
		module,
		c"_Z8readIconP8_IO_FILEP6DMIconimP19IconContextCallback",
		"readIcon",
	)?;

	ctx.pin_library()?;

	// SAFETY: exported and vtable-verified cdecl symbols on checked builds
	// 516.1687 and 516.1694 Linux with prototypes verified in IDA.
	let globals = unsafe {
		Globals {
			mode: selected,
			budget_bytes,
			orig_check: mem::transmute::<usize, IconContextCheckFn>(orig_check),
			orig_file: mem::transmute::<usize, IconContextFileFn>(orig_file),
			orig_free_file: mem::transmute::<usize, IconContextFreeFileFn>(orig_free_file),
			icon_context_base_free_file: base_free_file,
			op_new: mem::transmute::<usize, OpNewFn>(op_new),
			icon_copy_ctor: mem::transmute::<usize, IconCopyCtorFn>(icon_copy_ctor),
			icon_dec_ref: mem::transmute::<usize, IconDecRefFn>(icon_dec_ref),
			icon_default_ctor: mem::transmute::<usize, IconDefaultCtorFn>(icon_default_ctor),
			icon_dtor: mem::transmute::<usize, IconDtorFn>(icon_dtor),
			graphic_sort: mem::transmute::<usize, GraphicSortFn>(graphic_sort),
			read_icon: mem::transmute::<usize, ReadIconFn>(read_icon),
		}
	};
	let _ = GLOBALS.set(globals);

	detour(
		icon_manager_clear,
		hook_icon_manager_clear as *const () as usize,
		&ORIG_ICON_MANAGER_CLEAR,
		"icon_manager_clear",
	)?;
	write_vtable_slot(
		vtable,
		VTABLE_CHECK_SLOT,
		hook_server_icon_context_check as *const () as usize,
	)?;
	write_vtable_slot(
		vtable,
		VTABLE_SAVE_SLOT,
		hook_server_icon_context_save as *const () as usize,
	)?;

	BUDGET_BYTES.store(budget_bytes, Relaxed);
	INSTALLED.store(1, Relaxed);
	Ok(())
}
