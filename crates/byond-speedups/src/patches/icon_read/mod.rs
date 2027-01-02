// SPDX-License-Identifier: MPL-2.0

//! Fast PNG/DMI reader replacing `libpng 1.2.18` in `read_png` (`sub_575270` on
//! 516.1687 Linux, `0x576260` on 516.1694 Linux).
//!
//! `read_png` is the sole PNG decoder in `libbyond.so`, backing `readIcon`,
//! `readIconPixels`, `readPixels`, `getIconDirs`, `getIconPixelSize`, and
//! `getIconFullPixelCount`. Stock decodes through 2007 `libpng 1.2.18` with
//! `setjmp`, per-row buffers, an extra full-sheet copy into `malloc(4*w*h)`,
//! and a `strdup`/`sscanf`/`realloc` DMI header parser.
//!
//! Behind `BYOND_SPEEDUPS_ICON_READ` (`on` / `check` / `off`, default `on`),
//! this patch streams chunks directly from `FILE*`, inflates `IDAT` and `zTXt`
//! through a reusable `zlib-ng` inflater, unfilters with `fearless_simd`,
//! expands pixels straight into the `libc::malloc` output buffer, and parses
//! DMI `Description`/`Comment` headers without `sscanf`. Interlaced or corrupt
//! streams rewind and fall back cleanly to stock `read_png`.

mod dmi;
mod install;
mod png;

use crate::{
	GameThreadCell, byond,
	code::Mode,
	patches::{
		icon_blend::{DmGraphic, DmIcon, IconDtorFn},
		icon_extract::{IconAllocGraphicsFn, IconClearFn, IconMetricFn, OpNewFn, icons_equal},
		icon_rsc::IconDefaultCtorFn,
	},
};
use fearless_simd::Level;
pub use install::install;
use png::{DecodeOutcome, PngReadScratch, decode_png_stream};
use std::{
	ffi::c_void,
	mem::{self, MaybeUninit},
	ptr, slice,
	sync::{
		OnceLock,
		atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

pub(super) type ReadPngFn =
	unsafe extern "C" fn(*mut libc::FILE, *mut *mut u32, *mut u32, *mut u32, *mut DmIcon) -> i32;
pub(super) type GetMaxGraphicsFn = unsafe extern "C" fn() -> i32;
pub(super) type GraphicCtorFn = unsafe extern "C" fn(*mut DmGraphic, i32, i32, i8, i32);
pub(super) type GraphicResizeFn = unsafe extern "C" fn(*mut DmGraphic, i32, i32, i8) -> i32;

pub(super) struct Globals {
	pub mode: Mode,
	pub level: Level,
	pub op_new: OpNewFn,
	pub get_max_graphics: GetMaxGraphicsFn,
	pub icon_default_ctor: IconDefaultCtorFn,
	pub icon_dtor: IconDtorFn,
	pub icon_clear: IconClearFn,
	pub icon_alloc_graphics: IconAllocGraphicsFn,
	pub icon_tile_width: IconMetricFn,
	pub icon_tile_height: IconMetricFn,
	pub graphic_ctor: GraphicCtorFn,
	pub graphic_resize: GraphicResizeFn,
}

pub(super) static GLOBALS: OnceLock<Globals> = OnceLock::new();
pub(super) static ORIG_READ_PNG: AtomicUsize = AtomicUsize::new(0);

static READ_SCRATCH: GameThreadCell<Option<PngReadScratch>> = GameThreadCell::new(None);

pub(super) static MODE_TAG: AtomicUsize = AtomicUsize::new(0);
pub(super) static INSTALLED: AtomicUsize = AtomicUsize::new(0);
pub(super) static HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static HEADER_ONLY_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static PALETTE_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static RGBA_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static RGB_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static OTHER_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static FALLBACKS: AtomicU64 = AtomicU64::new(0);
pub(super) static MISMATCHES: AtomicU64 = AtomicU64::new(0);
static LOGGED_MISMATCH: AtomicBool = AtomicBool::new(false);

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"icon_read_mode={mode_name} icon_read_installed={} icon_read_hits={} \
		 icon_read_header_hits={} icon_read_palette_hits={} icon_read_rgba_hits={} \
		 icon_read_rgb_hits={} icon_read_other_hits={} icon_read_fallbacks={} \
		 icon_read_mismatches={}",
		INSTALLED.load(Relaxed),
		HITS.load(Relaxed),
		HEADER_ONLY_HITS.load(Relaxed),
		PALETTE_HITS.load(Relaxed),
		RGBA_HITS.load(Relaxed),
		RGB_HITS.load(Relaxed),
		OTHER_HITS.load(Relaxed),
		FALLBACKS.load(Relaxed),
		MISMATCHES.load(Relaxed),
	)
}

#[inline]
unsafe fn call_orig_read_png(
	stream: *mut libc::FILE,
	pixels_out: *mut *mut u32,
	w_out: *mut u32,
	h_out: *mut u32,
	icon_out: *mut DmIcon,
) -> i32 {
	let orig: ReadPngFn = unsafe { mem::transmute(ORIG_READ_PNG.load(Relaxed)) };
	unsafe { orig(stream, pixels_out, w_out, h_out, icon_out) }
}

fn record_mismatch(msg: &str) {
	MISMATCHES.fetch_add(1, Relaxed);
	if !LOGGED_MISMATCH.swap(true, Relaxed) {
		eprintln!("byond-speedups: icon_read check mismatch: {msg}");
	}
}

#[allow(clippy::too_many_arguments)]
unsafe fn verify_read_png(
	g: &Globals,
	stream: *mut libc::FILE,
	start_pos: libc::c_long,
	fast_end_pos: libc::c_long,
	fast_ret: i32,
	pixels_out: *mut *mut u32,
	w_out: *mut u32,
	h_out: *mut u32,
	icon_out: *mut DmIcon,
	pre_icon_header: Option<(i32, u8, u8, i32, i32)>,
) {
	if unsafe { libc::fseek(stream, start_pos, libc::SEEK_SET) } != 0 {
		return;
	}
	let mut stock_pixels: *mut u32 = ptr::null_mut();
	let mut stock_w: u32 = 0;
	let mut stock_h: u32 = 0;
	let mut stock_icon = MaybeUninit::<DmIcon>::uninit();
	let stock_icon_ptr = if let Some((icon_type, has_size_flag, unk5, tw, th)) = pre_icon_header {
		unsafe {
			(g.icon_default_ctor)(stock_icon.as_mut_ptr());
			let ic = &mut *stock_icon.as_mut_ptr();
			ic.icon_type = icon_type;
			ic.has_size_flag = has_size_flag;
			ic.unk5 = unk5;
			ic.tile_width = tw;
			ic.tile_height = th;
		}
		stock_icon.as_mut_ptr()
	} else {
		ptr::null_mut()
	};

	let stock_ret = unsafe {
		call_orig_read_png(
			stream,
			if pixels_out.is_null() {
				ptr::null_mut()
			} else {
				&mut stock_pixels
			},
			&mut stock_w,
			&mut stock_h,
			stock_icon_ptr,
		)
	};

	if stock_ret != fast_ret {
		record_mismatch(&format!(
			"return mismatch: fast={fast_ret} stock={stock_ret}"
		));
	} else if fast_ret != 0 {
		if !w_out.is_null() && unsafe { *w_out } != stock_w {
			record_mismatch(&format!(
				"width mismatch: fast={} stock={stock_w}",
				unsafe { *w_out }
			));
		} else if !h_out.is_null() && unsafe { *h_out } != stock_h {
			record_mismatch(&format!(
				"height mismatch: fast={} stock={stock_h}",
				unsafe { *h_out }
			));
		} else if !pixels_out.is_null() {
			let fast_px = unsafe { *pixels_out };
			if fast_px.is_null() != stock_pixels.is_null() {
				record_mismatch("pixel buffer nullness differs");
			} else if !fast_px.is_null() {
				let count = (stock_w as usize) * (stock_h as usize);
				let a = unsafe { slice::from_raw_parts(fast_px, count) };
				let b = unsafe { slice::from_raw_parts(stock_pixels, count) };
				if a != b {
					record_mismatch(&format!("pixel data differs ({stock_w}x{stock_h})"));
				}
			}
		}
		if !stock_icon_ptr.is_null() && !unsafe { icons_equal(icon_out, stock_icon_ptr) } {
			record_mismatch("DMIcon metadata differs");
		}
	}

	if !stock_pixels.is_null() {
		unsafe { libc::free(stock_pixels.cast::<c_void>()) };
	}
	if !stock_icon_ptr.is_null() {
		unsafe { (g.icon_dtor)(stock_icon_ptr) };
	}
	let _ = unsafe { libc::fseek(stream, fast_end_pos, libc::SEEK_SET) };
}

pub(super) unsafe extern "C" fn hook_read_png(
	stream: *mut libc::FILE,
	pixels_out: *mut *mut u32,
	w_out: *mut u32,
	h_out: *mut u32,
	icon_out: *mut DmIcon,
) -> i32 {
	let Some(g) = GLOBALS.get() else {
		return unsafe { call_orig_read_png(stream, pixels_out, w_out, h_out, icon_out) };
	};
	if stream.is_null() || !byond::on_game_thread() {
		return unsafe { call_orig_read_png(stream, pixels_out, w_out, h_out, icon_out) };
	}

	let start_pos = unsafe { libc::ftell(stream) };
	if start_pos < 0 {
		FALLBACKS.fetch_add(1, Relaxed);
		return unsafe { call_orig_read_png(stream, pixels_out, w_out, h_out, icon_out) };
	}

	if !pixels_out.is_null() {
		unsafe { *pixels_out = ptr::null_mut() };
	}

	// Snapshot incoming `DMIcon` fields before our decoder mutates `icon_out`
	// so `Mode::Check` can run stock `read_png` from the exact same pre-state.
	let pre_icon_header = if g.mode == Mode::Check && !icon_out.is_null() {
		let ic = unsafe { &*icon_out };
		Some((
			ic.icon_type,
			ic.has_size_flag,
			ic.unk5,
			ic.tile_width,
			ic.tile_height,
		))
	} else {
		None
	};

	// SAFETY: verified `on_game_thread()` above; `decode_png_stream` never
	// re-enters `read_png`.
	let scratch = unsafe {
		READ_SCRATCH
			.get_mut()
			.get_or_insert_with(PngReadScratch::new)
	};
	match unsafe { decode_png_stream(g, stream, pixels_out, w_out, h_out, icon_out, scratch) } {
		DecodeOutcome::Ok => {
			HITS.fetch_add(1, Relaxed);
			if g.mode == Mode::Check {
				let end_pos = unsafe { libc::ftell(stream) };
				unsafe {
					verify_read_png(
						g,
						stream,
						start_pos,
						end_pos,
						1,
						pixels_out,
						w_out,
						h_out,
						icon_out,
						pre_icon_header,
					);
				}
			}
			1
		}
		DecodeOutcome::BadSig => {
			HITS.fetch_add(1, Relaxed);
			if g.mode == Mode::Check {
				let end_pos = unsafe { libc::ftell(stream) };
				unsafe {
					verify_read_png(
						g,
						stream,
						start_pos,
						end_pos,
						0,
						pixels_out,
						w_out,
						h_out,
						icon_out,
						pre_icon_header,
					);
				}
			}
			0
		}
		DecodeOutcome::Fallback => {
			FALLBACKS.fetch_add(1, Relaxed);
			let _ = unsafe { libc::fseek(stream, start_pos, libc::SEEK_SET) };
			unsafe { call_orig_read_png(stream, pixels_out, w_out, h_out, icon_out) }
		}
	}
}
