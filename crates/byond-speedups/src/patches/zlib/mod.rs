// SPDX-License-Identifier: MPL-2.0

//! Replaces `libext.so`'s 2005 `zlib 1.2.3` exports with statically linked
//! 32-bit `zlib-ng` (`libz-ng-sys`, runtime AVX2 / AVX-512 / PCLMULQDQ).
//!
//! `libbyond.so` calls `compress`, `uncompress`, `crc32`, `deflateInit2_`,
//! `deflate`, `deflateEnd`, `inflateInit2_`, `inflate`, and `inflateEnd` for
//! network packets, gzip `.rsc`/savefile streams, and CRCs, and `libext.so`'s
//! `libpng 1.2.18` calls the rest of the standard zlib surface. Every symbol is
//! resolved dynamically from the loaded `libext.so` handle (no build-specific
//! byte masks).
//!
//! Because `byond_speedups_init` runs after world load, stateful hooks track
//! `z_stream.state` pointers initialized by `zlib-ng` in a thread-safe set and
//! forward any pre-init stream untouched to stock `libext.so`.

mod install;

use crate::code::Mode;
pub use install::install;
use libz_ng_sys::{Z_OK, Z_STREAM_END, Z_STREAM_ERROR, Z_VERSION_ERROR, z_stream};
use parking_lot::{Mutex, RwLock};
use rustc_hash::{FxHashMap, FxHashSet};
use std::{
	cell::Cell,
	collections::VecDeque,
	ffi::{c_char, c_int, c_uint, c_ulong},
	mem::{self, MaybeUninit},
	ptr, slice,
	sync::{
		LazyLock, OnceLock,
		atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

const _: () = assert!(mem::size_of::<z_stream>() == 56);
const _: () = assert!(mem::size_of::<c_ulong>() == mem::size_of::<usize>());

pub(super) type CompressFn =
	unsafe extern "C" fn(*mut u8, *mut c_ulong, *const u8, c_ulong) -> c_int;
pub(super) type Compress2Fn =
	unsafe extern "C" fn(*mut u8, *mut c_ulong, *const u8, c_ulong, c_int) -> c_int;
pub(super) type CompressBoundFn = unsafe extern "C" fn(c_ulong) -> c_ulong;
pub(super) type UncompressFn =
	unsafe extern "C" fn(*mut u8, *mut c_ulong, *const u8, c_ulong) -> c_int;
pub(super) type ChecksumFn = unsafe extern "C" fn(c_ulong, *const u8, c_uint) -> c_ulong;
pub(super) type DeflateInitFn =
	unsafe extern "C" fn(*mut z_stream, c_int, *const c_char, c_int) -> c_int;
pub(super) type DeflateInit2Fn = unsafe extern "C" fn(
	*mut z_stream,
	c_int,
	c_int,
	c_int,
	c_int,
	c_int,
	*const c_char,
	c_int,
) -> c_int;
pub(super) type StreamOpFn = unsafe extern "C" fn(*mut z_stream, c_int) -> c_int;
pub(super) type StreamResetFn = unsafe extern "C" fn(*mut z_stream) -> c_int;
pub(super) type DeflateParamsFn = unsafe extern "C" fn(*mut z_stream, c_int, c_int) -> c_int;
pub(super) type InflateInitFn = unsafe extern "C" fn(*mut z_stream, *const c_char, c_int) -> c_int;
pub(super) type InflateInit2Fn =
	unsafe extern "C" fn(*mut z_stream, c_int, *const c_char, c_int) -> c_int;

pub(super) static MODE: OnceLock<Mode> = OnceLock::new();
pub(super) static MODE_TAG: AtomicUsize = AtomicUsize::new(0);
pub(super) static INSTALLED: AtomicUsize = AtomicUsize::new(0);

pub(super) static ORIG_COMPRESS: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_COMPRESS2: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_COMPRESS_BOUND: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_UNCOMPRESS: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_CRC32: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_ADLER32: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_DEFLATE_INIT: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_DEFLATE_INIT2: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_DEFLATE: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_DEFLATE_RESET: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_DEFLATE_PARAMS: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_DEFLATE_END: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_INFLATE_INIT: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_INFLATE_INIT2: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_INFLATE: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_INFLATE_RESET: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_INFLATE_END: AtomicUsize = AtomicUsize::new(0);

static COMPRESS_CALLS: AtomicU64 = AtomicU64::new(0);
static UNCOMPRESS_CALLS: AtomicU64 = AtomicU64::new(0);
static CRC32_CALLS: AtomicU64 = AtomicU64::new(0);
static ADLER32_CALLS: AtomicU64 = AtomicU64::new(0);
static DEFLATE_CALLS: AtomicU64 = AtomicU64::new(0);
static INFLATE_CALLS: AtomicU64 = AtomicU64::new(0);
static PREINIT_FALLBACKS: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static MISMATCHES: AtomicU64 = AtomicU64::new(0);
static LOGGED_MISMATCH: AtomicBool = AtomicBool::new(false);

/// Set of live `z_stream.state` pointers allocated by `zlib-ng`. Any pointer
/// absent from this set belongs to a pre-init stock stream and is forwarded to
/// `libext.so`.
static ZNG_STREAMS: LazyLock<RwLock<FxHashSet<usize>>> =
	LazyLock::new(|| RwLock::new(FxHashSet::default()));

/// Active `Mode::Check` shadow verifiers keyed by `z_stream.state as usize`.
static SHADOW_INFLATE: LazyLock<Mutex<FxHashMap<usize, ShadowInflate>>> =
	LazyLock::new(|| Mutex::new(FxHashMap::default()));
static SHADOW_DEFLATE: LazyLock<Mutex<FxHashMap<usize, ShadowDeflate>>> =
	LazyLock::new(|| Mutex::new(FxHashMap::default()));

// `libext.so`'s own functions call each other through global relocations
// (e.g. `compress` -> `deflateInit_` -> `deflate` -> `adler32`). Setting this
// guard around stock calls in `Mode::Check` keeps those nested calls on stock
// `libext.so` instead of recursing into our hooks.
thread_local! {
	static IN_STOCK_CHECK: Cell<bool> = const { Cell::new(false) };
}

struct StockCheckGuard(bool);

impl StockCheckGuard {
	fn enter() -> Self {
		let prev = IN_STOCK_CHECK.replace(true);
		Self(prev)
	}
}

impl Drop for StockCheckGuard {
	fn drop(&mut self) {
		IN_STOCK_CHECK.set(self.0);
	}
}

#[inline]
fn is_check_mode() -> bool {
	MODE.get().copied() == Some(Mode::Check)
}

#[inline]
fn in_stock_check() -> bool {
	IN_STOCK_CHECK.get()
}

fn record_mismatch(what: &str) {
	MISMATCHES.fetch_add(1, Relaxed);
	if !LOGGED_MISMATCH.swap(true, Relaxed) {
		eprintln!("byond-speedups: zlib check mismatch: {what}");
	}
}

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"zlib_mode={mode_name} zlib_installed={} zlib_compress={} zlib_uncompress={} \
		 zlib_crc32={} zlib_adler32={} zlib_deflate={} zlib_inflate={} zlib_preinit_fallbacks={} \
		 zlib_checked={} zlib_mismatches={}",
		INSTALLED.load(Relaxed),
		COMPRESS_CALLS.load(Relaxed),
		UNCOMPRESS_CALLS.load(Relaxed),
		CRC32_CALLS.load(Relaxed),
		ADLER32_CALLS.load(Relaxed),
		DEFLATE_CALLS.load(Relaxed),
		INFLATE_CALLS.load(Relaxed),
		PREINIT_FALLBACKS.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHES.load(Relaxed),
	)
}

#[inline]
fn valid_init_abi(version: *const c_char, stream_size: c_int) -> bool {
	!version.is_null()
		&& unsafe { *version } == b'1' as c_char
		&& stream_size == mem::size_of::<z_stream>() as c_int
}

#[inline]
fn is_zng_stream(strm: *mut z_stream) -> bool {
	if strm.is_null() {
		return false;
	}
	// SAFETY: caller passed a live `z_stream*`.
	let state = unsafe { (*strm).state as usize };
	state != 0 && ZNG_STREAMS.read().contains(&state)
}

struct ShadowInflate {
	stock: Box<z_stream>,
	zng_out: VecDeque<u8>,
	stock_out: VecDeque<u8>,
	stock_ended: bool,
	failed: bool,
}

// SAFETY: only ever accessed while holding `SHADOW_INFLATE`'s `Mutex`.
unsafe impl Send for ShadowInflate {}

impl ShadowInflate {
	fn new(window_bits: Option<c_int>) -> Option<Self> {
		let mut stock = Box::<MaybeUninit<z_stream>>::new(MaybeUninit::zeroed());
		let _guard = StockCheckGuard::enter();
		let ret = match window_bits {
			Some(wb) => {
				let orig: InflateInit2Fn =
					unsafe { mem::transmute(ORIG_INFLATE_INIT2.load(Relaxed)) };
				unsafe { orig(stock.as_mut_ptr(), wb, c"1.2.3".as_ptr(), 56) }
			}
			None => {
				let orig: InflateInitFn =
					unsafe { mem::transmute(ORIG_INFLATE_INIT.load(Relaxed)) };
				unsafe { orig(stock.as_mut_ptr(), c"1.2.3".as_ptr(), 56) }
			}
		};
		if ret != Z_OK {
			return None;
		}
		// SAFETY: stock `inflateInit*` returned `Z_OK`, populating `zalloc`
		// and `zfree`.
		let stock = unsafe { stock.assume_init() };
		Some(Self {
			stock,
			zng_out: VecDeque::new(),
			stock_out: VecDeque::new(),
			stock_ended: false,
			failed: false,
		})
	}

	fn reset(&mut self) {
		self.zng_out.clear();
		self.stock_out.clear();
		self.stock_ended = false;
		self.failed = false;
		let _guard = StockCheckGuard::enter();
		let orig: StreamResetFn = unsafe { mem::transmute(ORIG_INFLATE_RESET.load(Relaxed)) };
		if unsafe { orig(&mut *self.stock) } != Z_OK {
			self.failed = true;
		}
	}

	fn verify_step(&mut self, consumed_in: &[u8], produced_out: &[u8], zng_ret: c_int) {
		if self.failed {
			return;
		}
		self.zng_out.extend(produced_out);
		let _guard = StockCheckGuard::enter();
		let orig: StreamOpFn = unsafe { mem::transmute(ORIG_INFLATE.load(Relaxed)) };
		let mut scratch = [0u8; 4096];
		self.stock.next_in = consumed_in.as_ptr().cast_mut();
		self.stock.avail_in = consumed_in.len() as u32;
		loop {
			self.stock.next_out = scratch.as_mut_ptr();
			self.stock.avail_out = scratch.len() as u32;
			let before_out = self.stock.avail_out;
			let before_in = self.stock.avail_in;
			let ret = unsafe { orig(&mut *self.stock, libz_ng_sys::Z_NO_FLUSH) };
			let got = (before_out - self.stock.avail_out) as usize;
			if got > 0 {
				self.stock_out.extend(&scratch[..got]);
			}
			match ret {
				Z_STREAM_END => {
					self.stock_ended = true;
					break;
				}
				Z_OK => {
					if self.stock.avail_in == 0 && self.stock.avail_out > 0 {
						break;
					}
				}
				libz_ng_sys::Z_BUF_ERROR => {
					if self.stock.avail_in == before_in && self.stock.avail_out == before_out {
						break;
					}
				}
				_ => {
					if zng_ret >= 0 {
						self.failed = true;
						record_mismatch(&format!("inflate stock error {ret} vs zng {zng_ret}"));
					}
					return;
				}
			}
		}

		// Compare every byte both decoders have produced so far.
		let cmp_len = self.zng_out.len().min(self.stock_out.len());
		for _ in 0..cmp_len {
			if self.zng_out.pop_front() != self.stock_out.pop_front() {
				self.failed = true;
				record_mismatch("inflate output byte differs from stock libext.so");
				return;
			}
		}
		if zng_ret == Z_STREAM_END {
			CHECKED.fetch_add(1, Relaxed);
			if !self.stock_ended || !self.zng_out.is_empty() || !self.stock_out.is_empty() {
				self.failed = true;
				record_mismatch(&format!(
					"inflate stream end mismatch (stock_ended={}, zng_rem={}, stock_rem={})",
					self.stock_ended,
					self.zng_out.len(),
					self.stock_out.len()
				));
			}
		}
	}
}

impl Drop for ShadowInflate {
	fn drop(&mut self) {
		let _guard = StockCheckGuard::enter();
		let orig: StreamResetFn = unsafe { mem::transmute(ORIG_INFLATE_END.load(Relaxed)) };
		unsafe {
			orig(&mut *self.stock);
		}
	}
}

struct ShadowDeflate {
	stock_inf: Box<z_stream>,
	expected_plain: VecDeque<u8>,
	stock_ended: bool,
	failed: bool,
}

// SAFETY: only ever accessed while holding `SHADOW_DEFLATE`'s `Mutex`.
unsafe impl Send for ShadowDeflate {}

impl ShadowDeflate {
	fn new(window_bits: c_int) -> Option<Self> {
		// Mirror deflate's framing mode so stock `inflateInit2_` validates the
		// exact stream format BYOND or a remote client will decode.
		let inf_wb = if window_bits < 0 {
			-15
		} else if window_bits > 15 {
			16 + 15
		} else {
			15
		};
		let mut stock_inf = Box::<MaybeUninit<z_stream>>::new(MaybeUninit::zeroed());
		let _guard = StockCheckGuard::enter();
		let orig: InflateInit2Fn = unsafe { mem::transmute(ORIG_INFLATE_INIT2.load(Relaxed)) };
		if unsafe { orig(stock_inf.as_mut_ptr(), inf_wb, c"1.2.3".as_ptr(), 56) } != Z_OK {
			return None;
		}
		// SAFETY: stock `inflateInit2_` returned `Z_OK`, populating `zalloc`
		// and `zfree`.
		let stock_inf = unsafe { stock_inf.assume_init() };
		Some(Self {
			stock_inf,
			expected_plain: VecDeque::new(),
			stock_ended: false,
			failed: false,
		})
	}

	fn reset(&mut self) {
		self.expected_plain.clear();
		self.stock_ended = false;
		self.failed = false;
		let _guard = StockCheckGuard::enter();
		let orig: StreamResetFn = unsafe { mem::transmute(ORIG_INFLATE_RESET.load(Relaxed)) };
		if unsafe { orig(&mut *self.stock_inf) } != Z_OK {
			self.failed = true;
		}
	}

	fn verify_step(&mut self, consumed_plain: &[u8], produced_comp: &[u8], zng_ret: c_int) {
		if self.failed {
			return;
		}
		self.expected_plain.extend(consumed_plain);
		if !produced_comp.is_empty() {
			let _guard = StockCheckGuard::enter();
			let orig: StreamOpFn = unsafe { mem::transmute(ORIG_INFLATE.load(Relaxed)) };
			let mut scratch = [0u8; 4096];
			self.stock_inf.next_in = produced_comp.as_ptr().cast_mut();
			self.stock_inf.avail_in = produced_comp.len() as u32;
			loop {
				self.stock_inf.next_out = scratch.as_mut_ptr();
				self.stock_inf.avail_out = scratch.len() as u32;
				let before_out = self.stock_inf.avail_out;
				let before_in = self.stock_inf.avail_in;
				let ret = unsafe { orig(&mut *self.stock_inf, libz_ng_sys::Z_NO_FLUSH) };
				let got = (before_out - self.stock_inf.avail_out) as usize;
				for &b in &scratch[..got] {
					if self.expected_plain.pop_front() != Some(b) {
						self.failed = true;
						record_mismatch("deflate stream failed stock inflate roundtrip");
						return;
					}
				}
				match ret {
					Z_STREAM_END => {
						self.stock_ended = true;
						break;
					}
					Z_OK => {
						if self.stock_inf.avail_in == 0 && self.stock_inf.avail_out > 0 {
							break;
						}
					}
					libz_ng_sys::Z_BUF_ERROR => {
						if self.stock_inf.avail_in == before_in
							&& self.stock_inf.avail_out == before_out
						{
							break;
						}
					}
					_ => {
						self.failed = true;
						record_mismatch(&format!(
							"stock inflate rejected zng deflate output with {ret}"
						));
						return;
					}
				}
			}
		}
		if zng_ret == Z_STREAM_END {
			CHECKED.fetch_add(1, Relaxed);
			if !self.stock_ended || !self.expected_plain.is_empty() {
				self.failed = true;
				record_mismatch(&format!(
					"deflate end roundtrip incomplete (stock_ended={}, remaining={})",
					self.stock_ended,
					self.expected_plain.len()
				));
			}
		}
	}
}

impl Drop for ShadowDeflate {
	fn drop(&mut self) {
		let _guard = StockCheckGuard::enter();
		let orig: StreamResetFn = unsafe { mem::transmute(ORIG_INFLATE_END.load(Relaxed)) };
		unsafe {
			orig(&mut *self.stock_inf);
		}
	}
}

unsafe fn verify_compressed_roundtrip(
	compressed: *const u8,
	compressed_len: usize,
	source: *const u8,
	source_len: usize,
	label: &str,
) {
	CHECKED.fetch_add(1, Relaxed);
	let mut restored = vec![0u8; source_len.max(1)];
	let mut restored_len: c_ulong = source_len as c_ulong;
	let ret = {
		let _guard = StockCheckGuard::enter();
		let orig_uncomp: UncompressFn = unsafe { mem::transmute(ORIG_UNCOMPRESS.load(Relaxed)) };
		unsafe {
			orig_uncomp(
				restored.as_mut_ptr(),
				&mut restored_len,
				compressed,
				compressed_len as c_ulong,
			)
		}
	};
	let want = if source_len == 0 {
		&[][..]
	} else {
		unsafe { slice::from_raw_parts(source, source_len) }
	};
	if ret != Z_OK || restored_len as usize != source_len || &restored[..source_len] != want {
		record_mismatch(&format!(
			"{label}: stock uncompress roundtrip failed (ret={ret}, \
			 len={restored_len}/{source_len})"
		));
	}
}

pub(super) unsafe extern "C" fn hook_compress(
	dest: *mut u8,
	dest_len: *mut c_ulong,
	source: *const u8,
	source_len: c_ulong,
) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: CompressFn = unsafe { mem::transmute(ORIG_COMPRESS.load(Relaxed)) };
		return unsafe { orig(dest, dest_len, source, source_len) };
	}
	COMPRESS_CALLS.fetch_add(1, Relaxed);
	let mut out_len = if dest_len.is_null() {
		0usize
	} else {
		unsafe { *dest_len as usize }
	};
	let ret = unsafe {
		libz_ng_sys::compress(
			dest,
			if dest_len.is_null() {
				ptr::null_mut()
			} else {
				&mut out_len
			},
			source,
			source_len as usize,
		)
	};
	if !dest_len.is_null() {
		unsafe { *dest_len = out_len as c_ulong };
	}
	if is_check_mode() && ret == Z_OK && !dest.is_null() {
		unsafe {
			verify_compressed_roundtrip(dest, out_len, source, source_len as usize, "compress")
		};
	}
	ret
}

pub(super) unsafe extern "C" fn hook_compress2(
	dest: *mut u8,
	dest_len: *mut c_ulong,
	source: *const u8,
	source_len: c_ulong,
	level: c_int,
) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: Compress2Fn = unsafe { mem::transmute(ORIG_COMPRESS2.load(Relaxed)) };
		return unsafe { orig(dest, dest_len, source, source_len, level) };
	}
	COMPRESS_CALLS.fetch_add(1, Relaxed);
	let mut out_len = if dest_len.is_null() {
		0usize
	} else {
		unsafe { *dest_len as usize }
	};
	let ret = unsafe {
		libz_ng_sys::compress2(
			dest,
			if dest_len.is_null() {
				ptr::null_mut()
			} else {
				&mut out_len
			},
			source,
			source_len as usize,
			level,
		)
	};
	if !dest_len.is_null() {
		unsafe { *dest_len = out_len as c_ulong };
	}
	if is_check_mode() && ret == Z_OK && !dest.is_null() {
		unsafe {
			verify_compressed_roundtrip(dest, out_len, source, source_len as usize, "compress2")
		};
	}
	ret
}

pub(super) unsafe extern "C" fn hook_compress_bound(source_len: c_ulong) -> c_ulong {
	if is_check_mode() && in_stock_check() {
		let orig: CompressBoundFn = unsafe { mem::transmute(ORIG_COMPRESS_BOUND.load(Relaxed)) };
		return unsafe { orig(source_len) };
	}
	unsafe { libz_ng_sys::compressBound(source_len as usize) as c_ulong }
}

pub(super) unsafe extern "C" fn hook_uncompress(
	dest: *mut u8,
	dest_len: *mut c_ulong,
	source: *const u8,
	source_len: c_ulong,
) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: UncompressFn = unsafe { mem::transmute(ORIG_UNCOMPRESS.load(Relaxed)) };
		return unsafe { orig(dest, dest_len, source, source_len) };
	}
	UNCOMPRESS_CALLS.fetch_add(1, Relaxed);
	let orig_cap = if dest_len.is_null() {
		0usize
	} else {
		unsafe { *dest_len as usize }
	};
	let mut out_len = orig_cap;
	let ret = unsafe {
		libz_ng_sys::uncompress(
			dest,
			if dest_len.is_null() {
				ptr::null_mut()
			} else {
				&mut out_len
			},
			source,
			source_len as usize,
		)
	};
	if !dest_len.is_null() {
		unsafe { *dest_len = out_len as c_ulong };
	}
	if is_check_mode() && !dest.is_null() && !dest_len.is_null() {
		CHECKED.fetch_add(1, Relaxed);
		let mut stock_buf = vec![0u8; orig_cap.max(1)];
		let mut stock_len = orig_cap as c_ulong;
		let stock_ret = {
			let _guard = StockCheckGuard::enter();
			let orig: UncompressFn = unsafe { mem::transmute(ORIG_UNCOMPRESS.load(Relaxed)) };
			unsafe { orig(stock_buf.as_mut_ptr(), &mut stock_len, source, source_len) }
		};
		let fast_slice = unsafe { slice::from_raw_parts(dest, out_len) };
		if stock_ret != ret
			|| (ret == Z_OK
				&& (stock_len as usize != out_len || &stock_buf[..out_len] != fast_slice))
		{
			record_mismatch(&format!(
				"uncompress mismatch: zng=({ret}, {out_len}) vs stock=({stock_ret}, {stock_len})"
			));
		}
	}
	ret
}

pub(super) unsafe extern "C" fn hook_crc32(crc: c_ulong, buf: *const u8, len: c_uint) -> c_ulong {
	if is_check_mode() && in_stock_check() {
		let orig: ChecksumFn = unsafe { mem::transmute(ORIG_CRC32.load(Relaxed)) };
		return unsafe { orig(crc, buf, len) };
	}
	CRC32_CALLS.fetch_add(1, Relaxed);
	let fast = unsafe { libz_ng_sys::crc32(crc, buf, len) };
	if is_check_mode() {
		CHECKED.fetch_add(1, Relaxed);
		let stock = {
			let _guard = StockCheckGuard::enter();
			let orig: ChecksumFn = unsafe { mem::transmute(ORIG_CRC32.load(Relaxed)) };
			unsafe { orig(crc, buf, len) }
		};
		if fast != stock {
			record_mismatch(&format!(
				"crc32 mismatch: zng={fast:#x} vs stock={stock:#x}"
			));
		}
	}
	fast
}

pub(super) unsafe extern "C" fn hook_adler32(
	adler: c_ulong,
	buf: *const u8,
	len: c_uint,
) -> c_ulong {
	if is_check_mode() && in_stock_check() {
		let orig: ChecksumFn = unsafe { mem::transmute(ORIG_ADLER32.load(Relaxed)) };
		return unsafe { orig(adler, buf, len) };
	}
	ADLER32_CALLS.fetch_add(1, Relaxed);
	let fast = unsafe { libz_ng_sys::adler32(adler, buf, len) };
	if is_check_mode() {
		CHECKED.fetch_add(1, Relaxed);
		let stock = {
			let _guard = StockCheckGuard::enter();
			let orig: ChecksumFn = unsafe { mem::transmute(ORIG_ADLER32.load(Relaxed)) };
			unsafe { orig(adler, buf, len) }
		};
		if fast != stock {
			record_mismatch(&format!(
				"adler32 mismatch: zng={fast:#x} vs stock={stock:#x}"
			));
		}
	}
	fast
}

pub(super) unsafe extern "C" fn hook_deflate_init(
	strm: *mut z_stream,
	level: c_int,
	version: *const c_char,
	stream_size: c_int,
) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: DeflateInitFn = unsafe { mem::transmute(ORIG_DEFLATE_INIT.load(Relaxed)) };
		return unsafe { orig(strm, level, version, stream_size) };
	}
	if !valid_init_abi(version, stream_size) {
		return Z_VERSION_ERROR;
	}
	if strm.is_null() {
		return Z_STREAM_ERROR;
	}
	let ret = unsafe { libz_ng_sys::zng_deflateInit(strm, level) };
	if ret == Z_OK {
		let state = unsafe { (*strm).state as usize };
		if state != 0 {
			ZNG_STREAMS.write().insert(state);
			if is_check_mode()
				&& let Some(shadow) = ShadowDeflate::new(15)
			{
				SHADOW_DEFLATE.lock().insert(state, shadow);
			}
		}
	}
	ret
}

#[allow(clippy::too_many_arguments)]
pub(super) unsafe extern "C" fn hook_deflate_init2(
	strm: *mut z_stream,
	level: c_int,
	method: c_int,
	window_bits: c_int,
	mem_level: c_int,
	strategy: c_int,
	version: *const c_char,
	stream_size: c_int,
) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: DeflateInit2Fn = unsafe { mem::transmute(ORIG_DEFLATE_INIT2.load(Relaxed)) };
		return unsafe {
			orig(
				strm,
				level,
				method,
				window_bits,
				mem_level,
				strategy,
				version,
				stream_size,
			)
		};
	}
	if !valid_init_abi(version, stream_size) {
		return Z_VERSION_ERROR;
	}
	if strm.is_null() {
		return Z_STREAM_ERROR;
	}
	let ret = unsafe {
		libz_ng_sys::zng_deflateInit2(strm, level, method, window_bits, mem_level, strategy)
	};
	if ret == Z_OK {
		let state = unsafe { (*strm).state as usize };
		if state != 0 {
			ZNG_STREAMS.write().insert(state);
			if is_check_mode()
				&& let Some(shadow) = ShadowDeflate::new(window_bits)
			{
				SHADOW_DEFLATE.lock().insert(state, shadow);
			}
		}
	}
	ret
}

pub(super) unsafe extern "C" fn hook_deflate(strm: *mut z_stream, flush: c_int) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: StreamOpFn = unsafe { mem::transmute(ORIG_DEFLATE.load(Relaxed)) };
		return unsafe { orig(strm, flush) };
	}
	if !is_zng_stream(strm) {
		if !strm.is_null() && unsafe { !(*strm).state.is_null() } {
			PREINIT_FALLBACKS.fetch_add(1, Relaxed);
		}
		let orig: StreamOpFn = unsafe { mem::transmute(ORIG_DEFLATE.load(Relaxed)) };
		return unsafe { orig(strm, flush) };
	}
	DEFLATE_CALLS.fetch_add(1, Relaxed);
	if is_check_mode() {
		let state = unsafe { (*strm).state as usize };
		let in_ptr = unsafe { (*strm).next_in };
		let in_avail = unsafe { (*strm).avail_in };
		let out_ptr = unsafe { (*strm).next_out };
		let out_avail = unsafe { (*strm).avail_out };
		let ret = unsafe { libz_ng_sys::deflate(strm, flush) };
		let consumed = in_avail.saturating_sub(unsafe { (*strm).avail_in }) as usize;
		let produced = out_avail.saturating_sub(unsafe { (*strm).avail_out }) as usize;
		if let Some(shadow) = SHADOW_DEFLATE.lock().get_mut(&state) {
			let plain = if consumed == 0 || in_ptr.is_null() {
				&[][..]
			} else {
				unsafe { slice::from_raw_parts(in_ptr, consumed) }
			};
			let comp = if produced == 0 || out_ptr.is_null() {
				&[][..]
			} else {
				unsafe { slice::from_raw_parts(out_ptr, produced) }
			};
			shadow.verify_step(plain, comp, ret);
		}
		return ret;
	}
	unsafe { libz_ng_sys::deflate(strm, flush) }
}

pub(super) unsafe extern "C" fn hook_deflate_reset(strm: *mut z_stream) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: StreamResetFn = unsafe { mem::transmute(ORIG_DEFLATE_RESET.load(Relaxed)) };
		return unsafe { orig(strm) };
	}
	if !is_zng_stream(strm) {
		if !strm.is_null() && unsafe { !(*strm).state.is_null() } {
			PREINIT_FALLBACKS.fetch_add(1, Relaxed);
		}
		let orig: StreamResetFn = unsafe { mem::transmute(ORIG_DEFLATE_RESET.load(Relaxed)) };
		return unsafe { orig(strm) };
	}
	let ret = unsafe { libz_ng_sys::deflateReset(strm) };
	if is_check_mode() && ret == Z_OK {
		let state = unsafe { (*strm).state as usize };
		if let Some(shadow) = SHADOW_DEFLATE.lock().get_mut(&state) {
			shadow.reset();
		}
	}
	ret
}

pub(super) unsafe extern "C" fn hook_deflate_params(
	strm: *mut z_stream,
	level: c_int,
	strategy: c_int,
) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: DeflateParamsFn = unsafe { mem::transmute(ORIG_DEFLATE_PARAMS.load(Relaxed)) };
		return unsafe { orig(strm, level, strategy) };
	}
	if !is_zng_stream(strm) {
		if !strm.is_null() && unsafe { !(*strm).state.is_null() } {
			PREINIT_FALLBACKS.fetch_add(1, Relaxed);
		}
		let orig: DeflateParamsFn = unsafe { mem::transmute(ORIG_DEFLATE_PARAMS.load(Relaxed)) };
		return unsafe { orig(strm, level, strategy) };
	}
	if is_check_mode() {
		let state = unsafe { (*strm).state as usize };
		let out_ptr = unsafe { (*strm).next_out };
		let out_avail = unsafe { (*strm).avail_out };
		let ret = unsafe { libz_ng_sys::deflateParams(strm, level, strategy) };
		let produced = out_avail.saturating_sub(unsafe { (*strm).avail_out }) as usize;
		if produced > 0
			&& !out_ptr.is_null()
			&& let Some(shadow) = SHADOW_DEFLATE.lock().get_mut(&state)
		{
			let comp = unsafe { slice::from_raw_parts(out_ptr, produced) };
			shadow.verify_step(&[], comp, ret);
		}
		return ret;
	}
	unsafe { libz_ng_sys::deflateParams(strm, level, strategy) }
}

pub(super) unsafe extern "C" fn hook_deflate_end(strm: *mut z_stream) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: StreamResetFn = unsafe { mem::transmute(ORIG_DEFLATE_END.load(Relaxed)) };
		return unsafe { orig(strm) };
	}
	if strm.is_null() {
		return Z_STREAM_ERROR;
	}
	let state = unsafe { (*strm).state as usize };
	// Remove before freeing `state` so no concurrent init can reuse the same
	// pointer address while it is still registered.
	let owned = state != 0 && ZNG_STREAMS.write().remove(&state);
	if !owned {
		if state != 0 {
			PREINIT_FALLBACKS.fetch_add(1, Relaxed);
		}
		let orig: StreamResetFn = unsafe { mem::transmute(ORIG_DEFLATE_END.load(Relaxed)) };
		return unsafe { orig(strm) };
	}
	if is_check_mode() {
		SHADOW_DEFLATE.lock().remove(&state);
	}
	unsafe { libz_ng_sys::deflateEnd(strm) }
}

pub(super) unsafe extern "C" fn hook_inflate_init(
	strm: *mut z_stream,
	version: *const c_char,
	stream_size: c_int,
) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: InflateInitFn = unsafe { mem::transmute(ORIG_INFLATE_INIT.load(Relaxed)) };
		return unsafe { orig(strm, version, stream_size) };
	}
	if !valid_init_abi(version, stream_size) {
		return Z_VERSION_ERROR;
	}
	if strm.is_null() {
		return Z_STREAM_ERROR;
	}
	let ret = unsafe { libz_ng_sys::zng_inflateInit(strm) };
	if ret == Z_OK {
		let state = unsafe { (*strm).state as usize };
		if state != 0 {
			ZNG_STREAMS.write().insert(state);
			if is_check_mode()
				&& let Some(shadow) = ShadowInflate::new(None)
			{
				SHADOW_INFLATE.lock().insert(state, shadow);
			}
		}
	}
	ret
}

pub(super) unsafe extern "C" fn hook_inflate_init2(
	strm: *mut z_stream,
	window_bits: c_int,
	version: *const c_char,
	stream_size: c_int,
) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: InflateInit2Fn = unsafe { mem::transmute(ORIG_INFLATE_INIT2.load(Relaxed)) };
		return unsafe { orig(strm, window_bits, version, stream_size) };
	}
	if !valid_init_abi(version, stream_size) {
		return Z_VERSION_ERROR;
	}
	if strm.is_null() {
		return Z_STREAM_ERROR;
	}
	let ret = unsafe { libz_ng_sys::zng_inflateInit2(strm, window_bits) };
	if ret == Z_OK {
		let state = unsafe { (*strm).state as usize };
		if state != 0 {
			ZNG_STREAMS.write().insert(state);
			if is_check_mode()
				&& let Some(shadow) = ShadowInflate::new(Some(window_bits))
			{
				SHADOW_INFLATE.lock().insert(state, shadow);
			}
		}
	}
	ret
}

pub(super) unsafe extern "C" fn hook_inflate(strm: *mut z_stream, flush: c_int) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: StreamOpFn = unsafe { mem::transmute(ORIG_INFLATE.load(Relaxed)) };
		return unsafe { orig(strm, flush) };
	}
	if !is_zng_stream(strm) {
		if !strm.is_null() && unsafe { !(*strm).state.is_null() } {
			PREINIT_FALLBACKS.fetch_add(1, Relaxed);
		}
		let orig: StreamOpFn = unsafe { mem::transmute(ORIG_INFLATE.load(Relaxed)) };
		return unsafe { orig(strm, flush) };
	}
	INFLATE_CALLS.fetch_add(1, Relaxed);
	if is_check_mode() {
		let state = unsafe { (*strm).state as usize };
		let in_ptr = unsafe { (*strm).next_in };
		let in_avail = unsafe { (*strm).avail_in };
		let out_ptr = unsafe { (*strm).next_out };
		let out_avail = unsafe { (*strm).avail_out };
		let ret = unsafe { libz_ng_sys::inflate(strm, flush) };
		let consumed = in_avail.saturating_sub(unsafe { (*strm).avail_in }) as usize;
		let produced = out_avail.saturating_sub(unsafe { (*strm).avail_out }) as usize;
		if let Some(shadow) = SHADOW_INFLATE.lock().get_mut(&state) {
			let cin = if consumed == 0 || in_ptr.is_null() {
				&[][..]
			} else {
				unsafe { slice::from_raw_parts(in_ptr, consumed) }
			};
			let pout = if produced == 0 || out_ptr.is_null() {
				&[][..]
			} else {
				unsafe { slice::from_raw_parts(out_ptr, produced) }
			};
			shadow.verify_step(cin, pout, ret);
		}
		return ret;
	}
	unsafe { libz_ng_sys::inflate(strm, flush) }
}

pub(super) unsafe extern "C" fn hook_inflate_reset(strm: *mut z_stream) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: StreamResetFn = unsafe { mem::transmute(ORIG_INFLATE_RESET.load(Relaxed)) };
		return unsafe { orig(strm) };
	}
	if !is_zng_stream(strm) {
		if !strm.is_null() && unsafe { !(*strm).state.is_null() } {
			PREINIT_FALLBACKS.fetch_add(1, Relaxed);
		}
		let orig: StreamResetFn = unsafe { mem::transmute(ORIG_INFLATE_RESET.load(Relaxed)) };
		return unsafe { orig(strm) };
	}
	let ret = unsafe { libz_ng_sys::inflateReset(strm) };
	if is_check_mode() && ret == Z_OK {
		let state = unsafe { (*strm).state as usize };
		if let Some(shadow) = SHADOW_INFLATE.lock().get_mut(&state) {
			shadow.reset();
		}
	}
	ret
}

pub(super) unsafe extern "C" fn hook_inflate_end(strm: *mut z_stream) -> c_int {
	if is_check_mode() && in_stock_check() {
		let orig: StreamResetFn = unsafe { mem::transmute(ORIG_INFLATE_END.load(Relaxed)) };
		return unsafe { orig(strm) };
	}
	if strm.is_null() {
		return Z_STREAM_ERROR;
	}
	let state = unsafe { (*strm).state as usize };
	let owned = state != 0 && ZNG_STREAMS.write().remove(&state);
	if !owned {
		if state != 0 {
			PREINIT_FALLBACKS.fetch_add(1, Relaxed);
		}
		let orig: StreamResetFn = unsafe { mem::transmute(ORIG_INFLATE_END.load(Relaxed)) };
		return unsafe { orig(strm) };
	}
	if is_check_mode() {
		SHADOW_INFLATE.lock().remove(&state);
	}
	unsafe { libz_ng_sys::inflateEnd(strm) }
}
