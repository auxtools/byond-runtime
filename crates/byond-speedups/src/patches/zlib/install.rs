// SPDX-License-Identifier: MPL-2.0

//! Hook installation for `BYOND_SPEEDUPS_ZLIB` (`libext.so` zlib 1.2.3 ->
//! statically linked `zlib-ng`).

use super::{
	INSTALLED, MODE, MODE_TAG, ORIG_ADLER32, ORIG_COMPRESS, ORIG_COMPRESS_BOUND, ORIG_COMPRESS2,
	ORIG_CRC32, ORIG_DEFLATE, ORIG_DEFLATE_END, ORIG_DEFLATE_INIT, ORIG_DEFLATE_INIT2,
	ORIG_DEFLATE_PARAMS, ORIG_DEFLATE_RESET, ORIG_INFLATE, ORIG_INFLATE_END, ORIG_INFLATE_INIT,
	ORIG_INFLATE_INIT2, ORIG_INFLATE_RESET, ORIG_UNCOMPRESS, hook_adler32, hook_compress,
	hook_compress_bound, hook_compress2, hook_crc32, hook_deflate, hook_deflate_end,
	hook_deflate_init, hook_deflate_init2, hook_deflate_params, hook_deflate_reset, hook_inflate,
	hook_inflate_end, hook_inflate_init, hook_inflate_init2, hook_inflate_reset, hook_uncompress,
};
use crate::code::{InstallCtx, Mode, detour, mode};
use std::{
	ffi::{CStr, c_void},
	mem,
	sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

struct HookSpec {
	symbol: &'static CStr,
	hook: usize,
	orig: &'static AtomicUsize,
}

fn resolve_libext_symbol(
	handle: *mut c_void,
	expected_base: *mut c_void,
	symbol: &CStr,
) -> Result<usize, String> {
	// SAFETY: `handle` is a live `dlopen(..., RTLD_NOLOAD)` handle for
	// `libext.so`.
	let ptr = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
	if ptr.is_null() {
		return Err(format!(
			"zlib: missing {} in libext.so",
			symbol.to_string_lossy()
		));
	}
	let mut info: libc::Dl_info = unsafe { mem::zeroed() };
	if unsafe { libc::dladdr(ptr, &mut info) } == 0 || info.dli_fbase != expected_base {
		return Err(format!(
			"zlib: {} resolved outside libext.so",
			symbol.to_string_lossy()
		));
	}
	Ok(ptr as usize)
}

/// `BYOND_SPEEDUPS_ZLIB` (`on` / `check` / `off`, default `on`).
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_ZLIB")?;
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

	// SAFETY: `RTLD_NOLOAD` looks up the already-loaded `libext.so` without
	// loading anything new.
	let handle =
		unsafe { libc::dlopen(c"libext.so".as_ptr(), libc::RTLD_LAZY | libc::RTLD_NOLOAD) };
	if handle.is_null() {
		return Err("zlib: libext.so is not loaded".to_owned());
	}

	// Pin the module base from `deflate_copyright` or `inflateInit_` so every
	// resolved export is proven to belong to `libext.so` (never system
	// `libz.so.1` loaded via `libcurl`).
	let anchor = unsafe { libc::dlsym(handle, c"inflateInit_".as_ptr()) };
	let mut anchor_info: libc::Dl_info = unsafe { mem::zeroed() };
	if anchor.is_null() || unsafe { libc::dladdr(anchor, &mut anchor_info) } == 0 {
		unsafe { libc::dlclose(handle) };
		return Err("zlib: could not identify libext.so base address".to_owned());
	}
	let expected_base = anchor_info.dli_fbase;
	let fname_ok = !anchor_info.dli_fname.is_null()
		&& unsafe { CStr::from_ptr(anchor_info.dli_fname) }
			.to_string_lossy()
			.contains("libext.so");
	if !fname_ok {
		unsafe { libc::dlclose(handle) };
		return Err("zlib: inflateInit_ did not resolve inside libext.so".to_owned());
	}

	let specs = [
		HookSpec {
			symbol: c"compress",
			hook: hook_compress as *const () as usize,
			orig: &ORIG_COMPRESS,
		},
		HookSpec {
			symbol: c"compress2",
			hook: hook_compress2 as *const () as usize,
			orig: &ORIG_COMPRESS2,
		},
		HookSpec {
			symbol: c"compressBound",
			hook: hook_compress_bound as *const () as usize,
			orig: &ORIG_COMPRESS_BOUND,
		},
		HookSpec {
			symbol: c"uncompress",
			hook: hook_uncompress as *const () as usize,
			orig: &ORIG_UNCOMPRESS,
		},
		HookSpec {
			symbol: c"crc32",
			hook: hook_crc32 as *const () as usize,
			orig: &ORIG_CRC32,
		},
		HookSpec {
			symbol: c"adler32",
			hook: hook_adler32 as *const () as usize,
			orig: &ORIG_ADLER32,
		},
		HookSpec {
			symbol: c"deflateInit_",
			hook: hook_deflate_init as *const () as usize,
			orig: &ORIG_DEFLATE_INIT,
		},
		HookSpec {
			symbol: c"deflateInit2_",
			hook: hook_deflate_init2 as *const () as usize,
			orig: &ORIG_DEFLATE_INIT2,
		},
		HookSpec {
			symbol: c"deflate",
			hook: hook_deflate as *const () as usize,
			orig: &ORIG_DEFLATE,
		},
		HookSpec {
			symbol: c"deflateReset",
			hook: hook_deflate_reset as *const () as usize,
			orig: &ORIG_DEFLATE_RESET,
		},
		HookSpec {
			symbol: c"deflateParams",
			hook: hook_deflate_params as *const () as usize,
			orig: &ORIG_DEFLATE_PARAMS,
		},
		HookSpec {
			symbol: c"deflateEnd",
			hook: hook_deflate_end as *const () as usize,
			orig: &ORIG_DEFLATE_END,
		},
		HookSpec {
			symbol: c"inflateInit_",
			hook: hook_inflate_init as *const () as usize,
			orig: &ORIG_INFLATE_INIT,
		},
		HookSpec {
			symbol: c"inflateInit2_",
			hook: hook_inflate_init2 as *const () as usize,
			orig: &ORIG_INFLATE_INIT2,
		},
		HookSpec {
			symbol: c"inflate",
			hook: hook_inflate as *const () as usize,
			orig: &ORIG_INFLATE,
		},
		HookSpec {
			symbol: c"inflateReset",
			hook: hook_inflate_reset as *const () as usize,
			orig: &ORIG_INFLATE_RESET,
		},
		HookSpec {
			symbol: c"inflateEnd",
			hook: hook_inflate_end as *const () as usize,
			orig: &ORIG_INFLATE_END,
		},
	];

	let mut resolved = Vec::with_capacity(specs.len());
	for spec in &specs {
		match resolve_libext_symbol(handle, expected_base, spec.symbol) {
			Ok(addr) => resolved.push((spec, addr)),
			Err(err) => {
				unsafe { libc::dlclose(handle) };
				return Err(err);
			}
		}
	}
	unsafe { libc::dlclose(handle) };

	ctx.pin_library()?;
	let _ = MODE.set(selected);

	for (spec, addr) in resolved {
		let label = spec.symbol.to_string_lossy();
		detour(addr, spec.hook, spec.orig, &format!("zlib {label}"))?;
	}

	INSTALLED.store(1, Relaxed);
	Ok(())
}
