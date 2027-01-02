// SPDX-License-Identifier: MPL-2.0

//! Thin safe wrappers over statically linked 32-bit `zlib-ng` (`libz-ng-sys`).
//!
//! Used by both `icon_rsc` (PNG encoding) and `icon_read` (PNG decoding) so
//! 32-bit Linux gets runtime AVX2, AVX-512, and PCLMULQDQ dispatch instead of
//! scalar fallback paths.

use std::{ffi::c_int, mem::MaybeUninit};

const _: () = assert!(std::mem::size_of::<libz_ng_sys::z_stream>() == 56);

#[inline]
pub fn crc32(init: u32, data: &[u8]) -> u32 {
	if data.is_empty() {
		return init;
	}
	// SAFETY: `data.as_ptr()` is readable for `data.len()` bytes; on 32-bit
	// x86 `usize` fits in `u32` without truncation.
	unsafe { libz_ng_sys::crc32(init, data.as_ptr(), data.len() as u32) }
}

#[inline]
pub fn compress_bound(len: usize) -> usize {
	// SAFETY: pure arithmetic helper in `zlib-ng`.
	unsafe { libz_ng_sys::compressBound(len) }
}

/// Reusable zlib-format (`windowBits = 15`) deflate state backed by `zlib-ng`.
pub struct Deflate {
	stream: Box<libz_ng_sys::z_stream>,
}

impl Deflate {
	pub fn new(level: i32) -> Self {
		// Keep `MaybeUninit` until `zng_deflateInit` fills `zalloc`/`zfree`
		// with non-null function pointers.
		let mut stream = Box::<MaybeUninit<libz_ng_sys::z_stream>>::new(MaybeUninit::zeroed());
		let ret = unsafe { libz_ng_sys::zng_deflateInit(stream.as_mut_ptr(), level as c_int) };
		assert_eq!(ret, libz_ng_sys::Z_OK, "zng_deflateInit failed: {ret}");
		// SAFETY: `zng_deflateInit` returned `Z_OK`, initializing all fields
		// including `zalloc`/`zfree`.
		let stream = unsafe { stream.assume_init() };
		Self { stream }
	}

	/// Resets the compressor and appends a complete zlib stream for `input` to
	/// `out`. Returns `false` only on an unexpected `zlib-ng` error.
	pub fn compress_append(&mut self, input: &[u8], out: &mut Vec<u8>) -> bool {
		// SAFETY: `self.stream` was initialized by `zng_deflateInit`.
		let reset = unsafe { libz_ng_sys::deflateReset(&mut *self.stream) };
		if reset != libz_ng_sys::Z_OK {
			return false;
		}
		let start_len = out.len();
		let bound = compress_bound(input.len()).max(64);
		out.resize(start_len + bound, 0);

		self.stream.next_in = input.as_ptr().cast_mut();
		self.stream.avail_in = input.len() as u32;
		let mut written = 0usize;

		loop {
			let avail_out = out.len() - (start_len + written);
			self.stream.next_out = unsafe { out.as_mut_ptr().add(start_len + written) };
			self.stream.avail_out = avail_out as u32;
			// SAFETY: `next_in`/`next_out` point to valid live slices for this
			// call.
			let ret = unsafe { libz_ng_sys::deflate(&mut *self.stream, libz_ng_sys::Z_FINISH) };
			written = self.stream.total_out;
			match ret {
				libz_ng_sys::Z_STREAM_END => {
					out.truncate(start_len + written);
					return true;
				}
				libz_ng_sys::Z_OK | libz_ng_sys::Z_BUF_ERROR => {
					let new_len = out.len().saturating_mul(2).max(start_len + written + 256);
					out.resize(new_len, 0);
				}
				_ => {
					out.truncate(start_len);
					return false;
				}
			}
		}
	}
}

impl Drop for Deflate {
	fn drop(&mut self) {
		// SAFETY: `self.stream` was initialized by `zng_deflateInit`.
		unsafe {
			libz_ng_sys::deflateEnd(&mut *self.stream);
		}
	}
}

/// Reusable zlib-format (`windowBits = 15`) inflate state backed by `zlib-ng`.
pub struct Inflate {
	stream: Box<libz_ng_sys::z_stream>,
}

impl Inflate {
	pub fn new() -> Self {
		let mut stream = Box::<MaybeUninit<libz_ng_sys::z_stream>>::new(MaybeUninit::zeroed());
		let ret = unsafe { libz_ng_sys::zng_inflateInit(stream.as_mut_ptr()) };
		assert_eq!(ret, libz_ng_sys::Z_OK, "zng_inflateInit failed: {ret}");
		// SAFETY: `zng_inflateInit` returned `Z_OK`, initializing all fields
		// including `zalloc`/`zfree`.
		let stream = unsafe { stream.assume_init() };
		Self { stream }
	}

	#[inline]
	pub fn reset(&mut self) -> bool {
		// SAFETY: `self.stream` was initialized by `zng_inflateInit`.
		unsafe { libz_ng_sys::inflateReset(&mut *self.stream) == libz_ng_sys::Z_OK }
	}

	/// Feeds one compressed chunk into an in-progress inflate stream, writing
	/// decompressed bytes into `out[*out_pos..]`.
	///
	/// Returns `Ok(true)` once `Z_STREAM_END` is reached, `Ok(false)` when all
	/// input bytes were consumed and more chunks are needed, or `Err(())` on a
	/// corrupt stream or output buffer overflow.
	pub fn push_chunk(
		&mut self,
		input: &[u8],
		out: &mut [u8],
		out_pos: &mut usize,
	) -> Result<bool, ()> {
		if input.is_empty() {
			return Ok(false);
		}
		self.stream.next_in = input.as_ptr().cast_mut();
		self.stream.avail_in = input.len() as u32;
		loop {
			let rem_out = out.len().saturating_sub(*out_pos);
			self.stream.next_out = unsafe { out.as_mut_ptr().add(*out_pos) };
			self.stream.avail_out = rem_out as u32;
			let before_out = self.stream.avail_out;
			let before_in = self.stream.avail_in;
			// SAFETY: `next_in`/`next_out` point inside `input` and `out`.
			let ret = unsafe { libz_ng_sys::inflate(&mut *self.stream, libz_ng_sys::Z_NO_FLUSH) };
			*out_pos += (before_out - self.stream.avail_out) as usize;
			match ret {
				libz_ng_sys::Z_STREAM_END => return Ok(true),
				libz_ng_sys::Z_OK => {
					if self.stream.avail_in == 0 {
						return Ok(false);
					}
					if self.stream.avail_out == 0 {
						// Output buffer is full while more compressed data
						// remains.
						return Err(());
					}
				}
				libz_ng_sys::Z_BUF_ERROR => {
					if self.stream.avail_in == 0 {
						return Ok(false);
					}
					if self.stream.avail_in == before_in && self.stream.avail_out == before_out {
						return Err(());
					}
				}
				_ => return Err(()),
			}
		}
	}

	/// Resets the decompressor and inflates a complete zlib stream into `out`,
	/// failing if decompressed size would exceed `max_out`.
	pub fn decompress_vec(&mut self, input: &[u8], out: &mut Vec<u8>, max_out: usize) -> bool {
		if !self.reset() {
			return false;
		}
		out.clear();
		let initial = input.len().saturating_mul(4).clamp(256, max_out.max(256));
		out.resize(initial.min(max_out.max(1)), 0);

		self.stream.next_in = input.as_ptr().cast_mut();
		self.stream.avail_in = input.len() as u32;
		let mut produced = 0usize;

		loop {
			let avail_out = out.len() - produced;
			self.stream.next_out = unsafe { out.as_mut_ptr().add(produced) };
			self.stream.avail_out = avail_out as u32;
			let before_out = self.stream.avail_out;
			let before_in = self.stream.avail_in;
			// SAFETY: `next_in`/`next_out` point inside `input` and `out`.
			let ret = unsafe { libz_ng_sys::inflate(&mut *self.stream, libz_ng_sys::Z_FINISH) };
			produced += (before_out - self.stream.avail_out) as usize;
			match ret {
				libz_ng_sys::Z_STREAM_END => {
					out.truncate(produced);
					return true;
				}
				libz_ng_sys::Z_OK | libz_ng_sys::Z_BUF_ERROR => {
					if self.stream.avail_out == 0 {
						if out.len() >= max_out {
							out.clear();
							return false;
						}
						let new_len = out.len().saturating_mul(2).min(max_out);
						out.resize(new_len, 0);
						continue;
					}
					if self.stream.avail_in == before_in && self.stream.avail_out == before_out {
						out.clear();
						return false;
					}
				}
				_ => {
					out.clear();
					return false;
				}
			}
		}
	}
}

impl Drop for Inflate {
	fn drop(&mut self) {
		// SAFETY: `self.stream` was initialized by `zng_inflateInit`.
		unsafe {
			libz_ng_sys::inflateEnd(&mut *self.stream);
		}
	}
}

#[cfg(test)]
mod tests {
	use super::{Deflate, Inflate, crc32};

	#[test]
	fn crc32_matches_known_vectors() {
		assert_eq!(crc32(0, b""), 0);
		assert_eq!(crc32(0, b"123456789"), 0xCBF4_3926);
		let split = crc32(crc32(0, b"1234"), b"56789");
		assert_eq!(split, 0xCBF4_3926);
	}

	#[test]
	fn deflate_and_inflate_roundtrip_reused_state() {
		let mut def = Deflate::new(2);
		let mut inf = Inflate::new();
		let mut compressed = Vec::new();
		let mut restored = Vec::new();

		for &len in &[0usize, 1, 37, 4096, 65536] {
			let plain: Vec<u8> = (0..len)
				.map(|i| ((i * 31 + (i >> 3)) & 0xFF) as u8)
				.collect();
			compressed.clear();
			assert!(def.compress_append(&plain, &mut compressed));
			assert!(inf.decompress_vec(&compressed, &mut restored, 1024 * 1024));
			assert_eq!(restored, plain);

			// Streaming chunk-by-chunk inflate into an exact-size buffer.
			assert!(inf.reset());
			let mut exact = vec![0u8; len];
			let mut pos = 0usize;
			let mut ended = false;
			for chunk in compressed.chunks(17) {
				if inf.push_chunk(chunk, &mut exact, &mut pos).unwrap() {
					ended = true;
					break;
				}
			}
			assert!(ended);
			assert_eq!(pos, len);
			assert_eq!(exact, plain);
		}
	}
}
