// SPDX-License-Identifier: MPL-2.0

//! Byte-budgeted decoded-`.dmi` cache replacing `IconManager`'s 21-entry
//! `List 1` cap behind `ServerIconContext::Check` and
//! `ServerIconContext::Save`.
//!
//! Stock DreamDaemon caches only 21 decoded `.dmi` sheets in `IconManager`'s
//! `List 1`, and leaves `ServerIconContext::Save` pointing at the base
//! `IconContext::Save` (`return 0;`).
//! Every eviction past 21 sheets forces subsequent `/icon/Blend`,
//! `/proc/getFlatIcon`, and `new /icon(dmi, state, ...)` calls to re-decode
//! the entire `.dmi` through `readIcon`, throwing the decoded `DMIcon` away on
//! return.
//!
//! Behind `BYOND_SPEEDUPS_ICON_CACHE` (`on` / `check` / `off`, default `on`)
//! and `BYOND_SPEEDUPS_ICON_CACHE_MB` (default `96`, range `1..=512`), this
//! patch:
//! - replaces `ServerIconContext`'s vtable slot `[2]` (`Check`) with an O(1)
//!   byte-budgeted LRU lookup;
//! - replaces `ServerIconContext`'s vtable slot `[5]` (`Save`) so every cold
//!   `readIcon` miss in `icon_ops_load_resource` (and nested DDMI loads) stores
//!   a metadata-cloned `DMIcon` sharing `PixBits` refcounts with zero pixel
//!   copies;
//! - detours `icon_manager_clear` so `world.Reboot()` and server teardown
//!   release every cached `DMIcon` via `DMIcon::DecRef`.

mod cache;
mod install;

use crate::{
	GameThreadCell,
	byond::{self, NO_ID},
	code::Mode,
	patches::{
		icon_blend::{DmIcon, GraphicSortFn, IconCopyCtorFn, IconDtorFn},
		icon_extract::{OpNewFn, icons_equal, is_graphic_sorted},
		icon_rsc::{IconDefaultCtorFn, ReadIconFn},
	},
};
use cache::{DecodedIconCache, InsertOutcome};
pub use install::install;
use std::{
	ffi::{CStr, c_void},
	mem::{self, MaybeUninit},
	ptr, slice,
	sync::{
		OnceLock,
		atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

pub const DEFAULT_BUDGET_MB: u32 = 96;
pub const MIN_BUDGET_MB: u32 = 1;
pub const MAX_BUDGET_MB: u32 = 512;

#[repr(C)]
pub(super) struct IconContext {
	pub vtable: *const usize,
	pub version: i32,
	pub delay_scale: u32,
}

pub(super) type IconContextCheckFn = unsafe extern "C" fn(*mut IconContext, u32) -> *const DmIcon;
pub(super) type IconContextFileFn = unsafe extern "C" fn(*mut IconContext, u32) -> *mut libc::FILE;
pub(super) type IconContextFreeFileFn = unsafe extern "C" fn(*mut IconContext, *mut libc::FILE);
pub(super) type IconManagerClearFn = unsafe extern "C" fn(*mut c_void) -> i32;
pub(super) type IconDecRefFn = unsafe extern "C" fn(*mut DmIcon) -> i32;

pub(super) struct Globals {
	pub mode: Mode,
	pub budget_bytes: usize,
	pub orig_check: IconContextCheckFn,
	pub orig_file: IconContextFileFn,
	pub orig_free_file: IconContextFreeFileFn,
	pub icon_context_base_free_file: usize,
	pub op_new: OpNewFn,
	pub icon_copy_ctor: IconCopyCtorFn,
	pub icon_dec_ref: IconDecRefFn,
	pub icon_default_ctor: IconDefaultCtorFn,
	pub icon_dtor: IconDtorFn,
	pub graphic_sort: GraphicSortFn,
	pub read_icon: ReadIconFn,
}

pub(super) static GLOBALS: OnceLock<Globals> = OnceLock::new();
pub(super) static ORIG_ICON_MANAGER_CLEAR: AtomicUsize = AtomicUsize::new(0);

static CACHE: GameThreadCell<Option<DecodedIconCache>> = GameThreadCell::new(None);
static IN_VERIFY: AtomicBool = AtomicBool::new(false);
static LOGGED_MISMATCH: AtomicBool = AtomicBool::new(false);

pub(super) static MODE_TAG: AtomicUsize = AtomicUsize::new(0);
pub(super) static INSTALLED: AtomicUsize = AtomicUsize::new(0);
pub(super) static BUDGET_BYTES: AtomicUsize = AtomicUsize::new(0);
pub(super) static HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static MISSES: AtomicU64 = AtomicU64::new(0);
pub(super) static INSERTS: AtomicU64 = AtomicU64::new(0);
pub(super) static EVICTIONS: AtomicU64 = AtomicU64::new(0);
pub(super) static TOO_LARGE: AtomicU64 = AtomicU64::new(0);
pub(super) static CLEARS: AtomicU64 = AtomicU64::new(0);
pub(super) static LIVE_ENTRIES: AtomicUsize = AtomicUsize::new(0);
pub(super) static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
pub(super) static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);
pub(super) static CHECKED: AtomicU64 = AtomicU64::new(0);
pub(super) static MISMATCHES: AtomicU64 = AtomicU64::new(0);

pub fn on_reboot() {
	if INSTALLED.load(Relaxed) == 0 || !byond::on_game_thread() {
		return;
	}
	clear_cache();
}

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"icon_cache_mode={mode_name} icon_cache_installed={} icon_cache_budget_bytes={} \
		 icon_cache_hits={} icon_cache_misses={} icon_cache_inserts={} icon_cache_evictions={} \
		 icon_cache_too_large={} icon_cache_clears={} icon_cache_entries={} icon_cache_bytes={} \
		 icon_cache_peak_bytes={} icon_cache_checked={} icon_cache_mismatches={}",
		INSTALLED.load(Relaxed),
		BUDGET_BYTES.load(Relaxed),
		HITS.load(Relaxed),
		MISSES.load(Relaxed),
		INSERTS.load(Relaxed),
		EVICTIONS.load(Relaxed),
		TOO_LARGE.load(Relaxed),
		CLEARS.load(Relaxed),
		LIVE_ENTRIES.load(Relaxed),
		LIVE_BYTES.load(Relaxed),
		PEAK_BYTES.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHES.load(Relaxed),
	)
}

fn clear_cache() {
	let Some(g) = GLOBALS.get() else {
		return;
	};
	// SAFETY: callers check `on_game_thread()`, and no other reference to
	// `CACHE` is live while `clear_cache` runs.
	let freed = unsafe {
		match CACHE.get_mut().as_mut() {
			Some(cache) => cache.clear(|ptr| {
				(g.icon_dec_ref)(ptr as *mut DmIcon);
			}),
			None => 0,
		}
	};
	if freed > 0 {
		LIVE_ENTRIES.store(0, Relaxed);
		LIVE_BYTES.store(0, Relaxed);
	}
}

#[inline]
unsafe fn is_cacheable_icon(icon: *const DmIcon) -> bool {
	if icon.is_null() {
		return false;
	}
	// SAFETY: `icon` is a live `DMIcon` passed from BYOND's `Save` or `Check`.
	let ic = unsafe { &*icon };
	ic.icon_type != 6
		&& ic.tile_width > 0
		&& ic.tile_height > 0
		&& ic.num_graphics > 0
		&& !ic.graphics.is_null()
}

/// Estimates heap RAM owned by a decoded `DMIcon` (metadata + `ColRGBA` pixel
/// buffers across all frames, including conservative allocator chunk overhead).
unsafe fn estimate_dmicon_bytes(icon: *const DmIcon) -> usize {
	if icon.is_null() {
		return 0;
	}
	// SAFETY: `icon` is a valid decoded `DMIcon`.
	unsafe {
		let ic = &*icon;
		if ic.num_graphics <= 0 || ic.graphics.is_null() {
			return 0;
		}
		let ng = ic.num_graphics as usize;
		let mut total = 32usize.saturating_add(ng.saturating_mul(4));
		let graphics = slice::from_raw_parts(ic.graphics, ng);
		for &gr in graphics {
			if gr.is_null() {
				continue;
			}
			let gr = &*gr;
			let name_bytes = if gr.name.is_null() {
				0
			} else {
				CStr::from_ptr(gr.name).to_bytes_with_nul().len()
			};
			let nf = gr.num_frames.max(0) as usize;
			total = total
				.saturating_add(40)
				.saturating_add(name_bytes)
				.saturating_add(nf.saturating_mul(4));
			if nf == 0 || gr.frames.is_null() {
				continue;
			}
			let frames = slice::from_raw_parts(gr.frames, nf);
			for &fr in frames {
				if fr.is_null() {
					continue;
				}
				total = total.saturating_add(40);
				let pb = (*fr).pixbits;
				if pb.is_null() {
					continue;
				}
				let px = (*pb).pixel_count.max(0) as usize;
				total = total
					.saturating_add(40)
					.saturating_add(px.saturating_mul(4));
			}
		}
		total
	}
}

/// Clones `src`'s lightweight `DMIcon` metadata (sharing `PixBits` refcounts
/// with zero pixel copies) and inserts it into the byte-budgeted LRU cache.
unsafe fn cache_clone(g: &Globals, rsrc_id: u32, src: *const DmIcon) -> bool {
	if !unsafe { is_cacheable_icon(src) } {
		return false;
	}
	let bytes = unsafe { estimate_dmicon_bytes(src) };
	if bytes == 0 || bytes > g.budget_bytes {
		TOO_LARGE.fetch_add(1, Relaxed);
		return false;
	}

	let cloned = unsafe { (g.op_new)(mem::size_of::<DmIcon>()) as *mut DmIcon };
	if cloned.is_null() {
		return false;
	}
	// SAFETY: `cloned` is freshly allocated `DMIcon` storage; `DMIcon`'s copy
	// constructor initializes `refcount = 1` and shares every frame's `PixBits`
	// by bumping `PixBits::refcount`.
	unsafe { (g.icon_copy_ctor)(cloned, src) };

	// SAFETY: game-thread exclusive access; `DMIcon::DecRef` never re-enters
	// `ServerIconContext::Check` or `Save`.
	let (outcome, live_entries, live_bytes, peak_bytes) = unsafe {
		let cache = CACHE
			.get_mut()
			.get_or_insert_with(|| DecodedIconCache::new(g.budget_bytes));
		let outcome = cache.insert(rsrc_id, cloned as usize, bytes, |evicted| {
			(g.icon_dec_ref)(evicted as *mut DmIcon);
		});
		(outcome, cache.len(), cache.used_bytes(), cache.peak_bytes())
	};

	match outcome {
		InsertOutcome::TooLarge => {
			unsafe { (g.icon_dec_ref)(cloned) };
			TOO_LARGE.fetch_add(1, Relaxed);
			false
		}
		InsertOutcome::Inserted { evicted } => {
			INSERTS.fetch_add(1, Relaxed);
			if evicted > 0 {
				EVICTIONS.fetch_add(evicted as u64, Relaxed);
			}
			LIVE_ENTRIES.store(live_entries, Relaxed);
			LIVE_BYTES.store(live_bytes, Relaxed);
			PEAK_BYTES.store(peak_bytes, Relaxed);
			true
		}
	}
}

struct VerifyGuard;

impl Drop for VerifyGuard {
	fn drop(&mut self) {
		IN_VERIFY.store(false, Relaxed);
	}
}

fn record_mismatch(msg: &str) {
	MISMATCHES.fetch_add(1, Relaxed);
	if !LOGGED_MISMATCH.swap(true, Relaxed) {
		eprintln!("byond-speedups: icon_cache check mismatch: {msg}");
	}
}

/// Cross-checks a cached `DMIcon` against a fresh `readIcon` from the `.rsc`
/// stream.
///
/// Composite `DDMI` resources (`icon_type == 6`) are skipped because `readIcon`
/// evaluates them recursively through `IconContextCallback` and
/// `icon_ops_eval`.
unsafe fn verify_cached_icon(
	g: &Globals,
	ctx: *mut IconContext,
	rsrc_id: u32,
	cached: *const DmIcon,
) {
	if ctx.is_null() {
		return;
	}
	IN_VERIFY.store(true, Relaxed);
	let _guard = VerifyGuard;

	let stream = unsafe { (g.orig_file)(ctx, rsrc_id) };
	if stream.is_null() {
		record_mismatch(&format!(
			"rsrc {rsrc_id}: ServerIconContext::File returned null"
		));
		return;
	}

	let start_pos = unsafe { libc::ftell(stream) };
	if start_pos < 0 {
		if g.orig_free_file as usize != g.icon_context_base_free_file {
			unsafe { (g.orig_free_file)(ctx, stream) };
		}
		return;
	}

	let mut magic = [0u8; 4];
	let got_magic = unsafe { libc::fread(magic.as_mut_ptr().cast::<c_void>(), 1, 4, stream) };
	let _ = unsafe { libc::fseek(stream, start_pos, libc::SEEK_SET) };
	if got_magic == 4 && &magic == b"DDMI" {
		if g.orig_free_file as usize != g.icon_context_base_free_file {
			unsafe { (g.orig_free_file)(ctx, stream) };
		}
		return;
	}

	let mut fresh = MaybeUninit::<DmIcon>::uninit();
	let ctx_ref = unsafe { &*ctx };
	unsafe { (g.icon_default_ctor)(fresh.as_mut_ptr()) };
	let ok = unsafe {
		(g.read_icon)(
			stream,
			fresh.as_mut_ptr(),
			ctx_ref.version,
			ctx_ref.delay_scale,
			ptr::null_mut(),
		)
	};
	if g.orig_free_file as usize != g.icon_context_base_free_file {
		unsafe { (g.orig_free_file)(ctx, stream) };
	}

	if ok == 0 {
		record_mismatch(&format!(
			"rsrc {rsrc_id}: fresh readIcon failed on cached icon"
		));
		unsafe { (g.icon_dtor)(fresh.as_mut_ptr()) };
		return;
	}

	let mut matched = unsafe { icons_equal(cached, fresh.as_ptr()) };
	if !matched {
		// Stock `*IconIcon` calls `DMGraphic::sort` in place on read-only
		// source icons. Accept frame-order-only differences if sorting the
		// fresh decode matches an already-sorted cached icon.
		let fresh_ref = unsafe { &*fresh.as_ptr() };
		if fresh_ref.num_graphics > 0 && !fresh_ref.graphics.is_null() {
			let graphics = unsafe {
				slice::from_raw_parts(fresh_ref.graphics, fresh_ref.num_graphics as usize)
			};
			for &gr in graphics {
				if !gr.is_null() && !unsafe { is_graphic_sorted(&*gr) } {
					unsafe { (g.graphic_sort)(gr) };
				}
			}
		}
		matched = unsafe { icons_equal(cached, fresh.as_ptr()) };
	}

	unsafe { (g.icon_dtor)(fresh.as_mut_ptr()) };
	CHECKED.fetch_add(1, Relaxed);
	if !matched {
		record_mismatch(&format!(
			"rsrc {rsrc_id}: cached DMIcon differs from fresh readIcon"
		));
	}
}

pub(super) unsafe extern "C" fn hook_server_icon_context_check(
	ctx: *mut IconContext,
	rsrc_id: u32,
) -> *const DmIcon {
	let Some(g) = GLOBALS.get() else {
		return ptr::null();
	};
	if rsrc_id == NO_ID || !byond::on_game_thread() || IN_VERIFY.load(Relaxed) {
		return unsafe { (g.orig_check)(ctx, rsrc_id) };
	}

	// SAFETY: game-thread exclusive access, no live borrow across calls.
	let hit = unsafe { CACHE.get_mut().as_mut().and_then(|c| c.get(rsrc_id)) };
	if let Some(addr) = hit {
		let cached = addr as *const DmIcon;
		HITS.fetch_add(1, Relaxed);
		if g.mode == Mode::Check {
			unsafe { verify_cached_icon(g, ctx, rsrc_id, cached) };
		}
		return cached;
	}

	MISSES.fetch_add(1, Relaxed);
	let stock = unsafe { (g.orig_check)(ctx, rsrc_id) };
	if !stock.is_null() {
		// Promote icons that were already materialized in List 1 before our
		// hook installed (so `hook_save` did not run during `orig_check`).
		let already_cached = unsafe {
			CACHE
				.get_mut()
				.as_ref()
				.is_some_and(|c| c.contains(rsrc_id))
		};
		if !already_cached {
			unsafe { cache_clone(g, rsrc_id, stock) };
		}
	}
	stock
}

pub(super) unsafe extern "C" fn hook_server_icon_context_save(
	_ctx: *mut IconContext,
	rsrc_id: u32,
	icon: *mut DmIcon,
) -> i32 {
	let Some(g) = GLOBALS.get() else {
		return 0;
	};
	if rsrc_id == NO_ID || !byond::on_game_thread() || IN_VERIFY.load(Relaxed) {
		return 0;
	}
	i32::from(unsafe { cache_clone(g, rsrc_id, icon) })
}

pub(super) unsafe extern "C" fn hook_icon_manager_clear(mgr: *mut c_void) -> i32 {
	if byond::on_game_thread() {
		clear_cache();
		CLEARS.fetch_add(1, Relaxed);
	}
	let orig: IconManagerClearFn = unsafe { mem::transmute(ORIG_ICON_MANAGER_CLEAR.load(Relaxed)) };
	unsafe { orig(mgr) }
}
