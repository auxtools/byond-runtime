// SPDX-License-Identifier: MPL-2.0

//! Hook installation for `BYOND_SPEEDUPS_ICON_READ` (516.1687 and 516.1694
//! Linux).

use super::{
	GLOBALS, GetMaxGraphicsFn, Globals, GraphicCtorFn, GraphicResizeFn, INSTALLED, MODE_TAG,
	ORIG_READ_PNG, hook_read_png,
};
use crate::{
	code::{InstallCtx, Mode, detour, expect_mask, mode},
	patches::{
		icon_blend::IconDtorFn,
		icon_extract::{IconAllocGraphicsFn, IconClearFn, IconMetricFn, OpNewFn},
		icon_rsc::IconDefaultCtorFn,
	},
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use byond_scan::Module;
use fearless_simd::Level;
use std::{ffi::CStr, mem, sync::atomic::Ordering::Relaxed};

const READ_PNG_MASK: &str = "55 89 E5 57 56 53 81 EC 6C 04 00 00 8B 45 0C C7 85 C0 FC FF FF 00 00 \
                             00 00 85 C0 74 09 8B 45 0C";

fn find_export(module: &Module, symbol: &CStr, label: &str) -> Result<usize, String> {
	module
		.find_export(symbol)
		.ok_or_else(|| format!("icon_read: {label} export not found"))
}

fn find_cxx_op_new() -> Result<usize, String> {
	let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"_Znwj".as_ptr()) };
	if ptr.is_null() {
		return Err("icon_read: missing dynamic symbol _Znwj".to_owned());
	}
	Ok(ptr as usize)
}

/// `BYOND_SPEEDUPS_ICON_READ` (`on` / `check` / `off`, default `on`).
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_ICON_READ")?;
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

	let (module, _) = ctx.checked_byond("icon_read")?;
	let read_png = ctx.resolve(SPEEDUPS_CATALOG, "read_png")?;
	expect_mask(read_png, READ_PNG_MASK, "read_png")?;

	let op_new = find_cxx_op_new()?;
	let get_max_graphics = find_export(module, c"_Z14getMaxGraphicsv", "getMaxGraphics")?;
	let icon_default_ctor = find_export(module, c"_ZN6DMIconC2Ev", "DMIcon::DMIcon()")?;
	let icon_dtor = find_export(module, c"_ZN6DMIconD2Ev", "DMIcon::~DMIcon")?;
	let icon_clear = find_export(module, c"_ZN6DMIcon5clearEv", "DMIcon::clear")?;
	let icon_alloc_graphics = find_export(
		module,
		c"_ZN6DMIcon16AllocateGraphicsEi",
		"DMIcon::AllocateGraphics",
	)?;
	let icon_tile_width = find_export(module, c"_ZN6DMIcon9tileWidthEv", "DMIcon::tileWidth")?;
	let icon_tile_height = find_export(module, c"_ZN6DMIcon10tileHeightEv", "DMIcon::tileHeight")?;
	let graphic_ctor = find_export(module, c"_ZN9DMGraphicC2Eiici", "DMGraphic::DMGraphic")?;
	let graphic_resize = find_export(module, c"_ZN9DMGraphic6resizeEiic", "DMGraphic::resize")?;

	ctx.pin_library()?;

	// SAFETY: exported cdecl symbols on checked builds 516.1687 and 516.1694
	// Linux with prototypes verified in IDA.
	let globals = unsafe {
		Globals {
			mode: selected,
			level: Level::new(),
			op_new: mem::transmute::<usize, OpNewFn>(op_new),
			get_max_graphics: mem::transmute::<usize, GetMaxGraphicsFn>(get_max_graphics),
			icon_default_ctor: mem::transmute::<usize, IconDefaultCtorFn>(icon_default_ctor),
			icon_dtor: mem::transmute::<usize, IconDtorFn>(icon_dtor),
			icon_clear: mem::transmute::<usize, IconClearFn>(icon_clear),
			icon_alloc_graphics: mem::transmute::<usize, IconAllocGraphicsFn>(icon_alloc_graphics),
			icon_tile_width: mem::transmute::<usize, IconMetricFn>(icon_tile_width),
			icon_tile_height: mem::transmute::<usize, IconMetricFn>(icon_tile_height),
			graphic_ctor: mem::transmute::<usize, GraphicCtorFn>(graphic_ctor),
			graphic_resize: mem::transmute::<usize, GraphicResizeFn>(graphic_resize),
		}
	};
	let _ = GLOBALS.set(globals);

	detour(
		read_png,
		hook_read_png as *const () as usize,
		&ORIG_READ_PNG,
		"read_png",
	)?;

	INSTALLED.store(1, Relaxed);
	Ok(())
}
