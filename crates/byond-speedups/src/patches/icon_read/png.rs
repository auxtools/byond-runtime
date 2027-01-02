// SPDX-License-Identifier: MPL-2.0

//! Fast non-interlaced PNG chunk reader, `zlib-ng` streaming inflater,
//! `fearless_simd` row unfiltering, and direct RGBA8888 expansion replacing
//! `libpng 1.2.18` in `read_png` (`sub_575270`).

use super::{
	Globals, HEADER_ONLY_HITS, OTHER_HITS, PALETTE_HITS, RGB_HITS, RGBA_HITS,
	dmi::apply_dmi_description,
};
use crate::{
	patches::icon_blend::DmIcon,
	zng::{self, Inflate},
};
use fearless_simd::{Level, Simd, SimdBase, dispatch};
use fearless_simd_macros::simd;
use std::{ffi::c_void, slice, sync::atomic::Ordering::Relaxed};

const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Cap chunk reads and inflated DMI text at generous bounds so malformed
/// headers fall back to stock `libpng` instead of allocating unbounded memory.
const MAX_CHUNK_LEN: usize = 64 * 1024 * 1024;
const MAX_DESC_LEN: usize = 16 * 1024 * 1024;
const MAX_DIM: u32 = 16384;

pub(super) struct PngReadScratch {
	pub inflate: Inflate,
	pub chunk_buf: Vec<u8>,
	pub desc_buf: Vec<u8>,
	pub raw_scanlines: Vec<u8>,
	pub name_buf: Vec<u8>,
	pub delays: Vec<f32>,
}

impl PngReadScratch {
	pub fn new() -> Self {
		Self {
			inflate: Inflate::new(),
			chunk_buf: Vec::new(),
			desc_buf: Vec::new(),
			raw_scanlines: Vec::new(),
			name_buf: Vec::new(),
			delays: Vec::new(),
		}
	}
}

pub(super) enum DecodeOutcome {
	/// Successfully decoded (returns `1` to caller).
	Ok,
	/// Definitely not a valid PNG signature (returns `0`, matching
	/// `png_check_sig` without invoking `libpng`).
	BadSig,
	/// Interlaced, unsupported, or corrupt stream: caller rewinds `stream` to
	/// `start_pos` and falls back to stock `read_png`.
	Fallback,
}

#[inline]
unsafe fn read_exact(stream: *mut libc::FILE, dst: &mut [u8]) -> bool {
	if dst.is_empty() {
		return true;
	}
	// SAFETY: `dst` is writable for `dst.len()` bytes; `stream` is live.
	let got = unsafe { libc::fread(dst.as_mut_ptr().cast::<c_void>(), 1, dst.len(), stream) };
	got == dst.len()
}

#[inline]
fn verify_chunk_crc(ty: &[u8; 4], data: &[u8], expected_crc: u32) -> bool {
	zng::crc32(zng::crc32(0, ty), data) == expected_crc
}

#[simd]
fn unfilter_up_simd<S: Simd>(simd: S, cur: &mut [u8], prev: &[u8]) {
	let n = S::u8s::LEN;
	let mut i = 0usize;
	while i + n <= cur.len() {
		let c = S::u8s::from_slice(simd, &cur[i..i + n]);
		let p = S::u8s::from_slice(simd, &prev[i..i + n]);
		(c + p).store_slice(&mut cur[i..i + n]);
		i += n;
	}
	while i < cur.len() {
		cur[i] = cur[i].wrapping_add(prev[i]);
		i += 1;
	}
}

#[simd]
fn unfilter_up_copy_simd<S: Simd>(simd: S, dst: &mut [u8], src: &[u8], prev: &[u8]) {
	let n = S::u8s::LEN;
	let mut i = 0usize;
	while i + n <= dst.len() {
		let s = S::u8s::from_slice(simd, &src[i..i + n]);
		let p = S::u8s::from_slice(simd, &prev[i..i + n]);
		(s + p).store_slice(&mut dst[i..i + n]);
		i += n;
	}
	while i < dst.len() {
		dst[i] = src[i].wrapping_add(prev[i]);
		i += 1;
	}
}

#[inline(always)]
fn paeth(a: u8, b: u8, c: u8) -> u8 {
	let a = i32::from(a);
	let b = i32::from(b);
	let c = i32::from(c);
	let p = a + b - c;
	let pa = (p - a).abs();
	let pb = (p - b).abs();
	let pc = (p - c).abs();
	if pa <= pb && pa <= pc {
		a as u8
	} else if pb <= pc {
		b as u8
	} else {
		c as u8
	}
}

/// Unfilters one PNG scanline in place. Returns `false` if `filter > 4`.
pub(super) fn unfilter_row_in_place(
	level: Level,
	filter: u8,
	cur: &mut [u8],
	prev: Option<&[u8]>,
	bpp: usize,
) -> bool {
	let len = cur.len();
	match filter {
		0 => true,
		1 => {
			for i in bpp..len {
				cur[i] = cur[i].wrapping_add(cur[i - bpp]);
			}
			true
		}
		2 => {
			if let Some(p) = prev {
				dispatch!(level, simd => unfilter_up_simd(simd, cur, p));
			}
			true
		}
		3 => {
			if let Some(p) = prev {
				for i in 0..bpp.min(len) {
					cur[i] = cur[i].wrapping_add(p[i] >> 1);
				}
				for i in bpp..len {
					let avg = ((u16::from(cur[i - bpp]) + u16::from(p[i])) >> 1) as u8;
					cur[i] = cur[i].wrapping_add(avg);
				}
			} else {
				for i in bpp..len {
					cur[i] = cur[i].wrapping_add(cur[i - bpp] >> 1);
				}
			}
			true
		}
		4 => {
			if let Some(p) = prev {
				for i in 0..bpp.min(len) {
					cur[i] = cur[i].wrapping_add(p[i]);
				}
				for i in bpp..len {
					let pred = paeth(cur[i - bpp], p[i], p[i - bpp]);
					cur[i] = cur[i].wrapping_add(pred);
				}
			} else {
				for i in bpp..len {
					cur[i] = cur[i].wrapping_add(cur[i - bpp]);
				}
			}
			true
		}
		_ => false,
	}
}

/// Unfilters one 8-bit RGBA (`bpp = 4`) scanline from `src` directly into the
/// destination pixel row `dst`, avoiding an extra full-image copy.
pub(super) fn unfilter_rgba_row_into(
	level: Level,
	filter: u8,
	src: &[u8],
	dst: &mut [u8],
	prev: Option<&[u8]>,
) -> bool {
	let len = dst.len();
	match filter {
		0 => {
			dst.copy_from_slice(src);
			true
		}
		1 => {
			let head = len.min(4);
			dst[..head].copy_from_slice(&src[..head]);
			let mut i = head;
			while i + 4 <= len {
				dst[i] = src[i].wrapping_add(dst[i - 4]);
				dst[i + 1] = src[i + 1].wrapping_add(dst[i - 3]);
				dst[i + 2] = src[i + 2].wrapping_add(dst[i - 2]);
				dst[i + 3] = src[i + 3].wrapping_add(dst[i - 1]);
				i += 4;
			}
			true
		}
		2 => {
			if let Some(p) = prev {
				dispatch!(level, simd => unfilter_up_copy_simd(simd, dst, src, p));
			} else {
				dst.copy_from_slice(src);
			}
			true
		}
		3 => {
			if let Some(p) = prev {
				let head = len.min(4);
				for i in 0..head {
					dst[i] = src[i].wrapping_add(p[i] >> 1);
				}
				let mut i = head;
				while i + 4 <= len {
					dst[i] =
						src[i].wrapping_add(((u16::from(dst[i - 4]) + u16::from(p[i])) >> 1) as u8);
					dst[i + 1] = src[i + 1]
						.wrapping_add(((u16::from(dst[i - 3]) + u16::from(p[i + 1])) >> 1) as u8);
					dst[i + 2] = src[i + 2]
						.wrapping_add(((u16::from(dst[i - 2]) + u16::from(p[i + 2])) >> 1) as u8);
					dst[i + 3] = src[i + 3]
						.wrapping_add(((u16::from(dst[i - 1]) + u16::from(p[i + 3])) >> 1) as u8);
					i += 4;
				}
			} else {
				let head = len.min(4);
				dst[..head].copy_from_slice(&src[..head]);
				let mut i = head;
				while i + 4 <= len {
					dst[i] = src[i].wrapping_add(dst[i - 4] >> 1);
					dst[i + 1] = src[i + 1].wrapping_add(dst[i - 3] >> 1);
					dst[i + 2] = src[i + 2].wrapping_add(dst[i - 2] >> 1);
					dst[i + 3] = src[i + 3].wrapping_add(dst[i - 1] >> 1);
					i += 4;
				}
			}
			true
		}
		4 => {
			if let Some(p) = prev {
				let head = len.min(4);
				for i in 0..head {
					dst[i] = src[i].wrapping_add(p[i]);
				}
				let mut i = head;
				while i + 4 <= len {
					dst[i] = src[i].wrapping_add(paeth(dst[i - 4], p[i], p[i - 4]));
					dst[i + 1] = src[i + 1].wrapping_add(paeth(dst[i - 3], p[i + 1], p[i - 3]));
					dst[i + 2] = src[i + 2].wrapping_add(paeth(dst[i - 2], p[i + 2], p[i - 2]));
					dst[i + 3] = src[i + 3].wrapping_add(paeth(dst[i - 1], p[i + 3], p[i - 1]));
					i += 4;
				}
			} else {
				let head = len.min(4);
				dst[..head].copy_from_slice(&src[..head]);
				let mut i = head;
				while i + 4 <= len {
					dst[i] = src[i].wrapping_add(dst[i - 4]);
					dst[i + 1] = src[i + 1].wrapping_add(dst[i - 3]);
					dst[i + 2] = src[i + 2].wrapping_add(dst[i - 2]);
					dst[i + 3] = src[i + 3].wrapping_add(dst[i - 1]);
					i += 4;
				}
			}
			true
		}
		_ => false,
	}
}

#[inline]
const fn rgba_u32(r: u8, g: u8, b: u8, a: u8) -> u32 {
	u32::from_le_bytes([r, g, b, a])
}

/// Expands unfiltered PNG scanlines (stored with their 1-byte filter prefix
/// per row inside `raw`) into `dst` (`width * height` RGBA8888 `u32`s).
#[allow(clippy::too_many_arguments)]
fn unfilter_and_expand(
	level: Level,
	color_type: u8,
	bit_depth: u8,
	width: usize,
	height: usize,
	row_bytes: usize,
	raw: &mut [u8],
	palette: &[[u8; 3]; 256],
	pal_alpha: &[u8; 256],
	trns_gray: Option<u16>,
	trns_rgb: Option<(u16, u16, u16)>,
	dst: &mut [u32],
) -> bool {
	let stride = 1 + row_bytes;

	// Fast path 1: 8-bit RGBA (`color_type == 6, bit_depth == 8`) unfilters
	// directly into the `dst` pixel buffer with zero intermediate copy.
	if color_type == 6 && bit_depth == 8 {
		RGBA_HITS.fetch_add(1, Relaxed);
		// SAFETY: `dst` has `width * height` `u32` pixels = `height *
		// row_bytes` bytes in native LE `[r, g, b, a]` order.
		let dst_bytes =
			unsafe { slice::from_raw_parts_mut(dst.as_mut_ptr().cast::<u8>(), dst.len() * 4) };
		for y in 0..height {
			let src_row = &raw[y * stride..(y + 1) * stride];
			let filter = src_row[0];
			let (prev_part, rest) = dst_bytes.split_at_mut(y * row_bytes);
			let dst_row = &mut rest[..row_bytes];
			let prev = (y > 0).then(|| &prev_part[(y - 1) * row_bytes..]);
			if !unfilter_rgba_row_into(level, filter, &src_row[1..], dst_row, prev) {
				return false;
			}
		}
		return true;
	}

	// Unfilter remaining formats in place inside `raw`.
	let bpp = match (color_type, bit_depth) {
		(0, 1 | 2 | 4 | 8) | (3, 1 | 2 | 4 | 8) => 1usize,
		(0, 16) | (4, 8) => 2,
		(2, 8) => 3,
		(4, 16) => 4,
		(2, 16) => 6,
		(6, 16) => 8,
		_ => return false,
	};

	for y in 0..height {
		let (before, after) = raw.split_at_mut(y * stride);
		let row = &mut after[..stride];
		let filter = row[0];
		let prev = (y > 0).then(|| &before[(y - 1) * stride + 1..y * stride]);
		if !unfilter_row_in_place(level, filter, &mut row[1..], prev, bpp) {
			return false;
		}
	}

	match color_type {
		// Fast path 2: indexed palette (`color_type == 3`, 1/2/4/8-bit).
		3 => {
			PALETTE_HITS.fetch_add(1, Relaxed);
			let mut lut = [0u32; 256];
			for i in 0..256 {
				let [r, g, b] = palette[i];
				lut[i] = rgba_u32(r, g, b, pal_alpha[i]);
			}
			for y in 0..height {
				let src = &raw[y * stride + 1..(y + 1) * stride];
				let out = &mut dst[y * width..(y + 1) * width];
				match bit_depth {
					8 => {
						for (px, &idx) in out.iter_mut().zip(src) {
							*px = lut[usize::from(idx)];
						}
					}
					4 => {
						let mut x = 0usize;
						for &byte in src {
							if x < width {
								out[x] = lut[usize::from(byte >> 4)];
								x += 1;
							}
							if x < width {
								out[x] = lut[usize::from(byte & 0x0F)];
								x += 1;
							}
						}
					}
					2 => {
						let mut x = 0usize;
						for &byte in src {
							for shift in [6u8, 4, 2, 0] {
								if x < width {
									out[x] = lut[usize::from((byte >> shift) & 0x03)];
									x += 1;
								}
							}
						}
					}
					1 => {
						let mut x = 0usize;
						for &byte in src {
							for shift in (0..8).rev() {
								if x < width {
									out[x] = lut[usize::from((byte >> shift) & 1)];
									x += 1;
								}
							}
						}
					}
					_ => return false,
				}
			}
			true
		}
		// RGB (8-bit or 16-bit), optional tRNS color key.
		2 => {
			RGB_HITS.fetch_add(1, Relaxed);
			for y in 0..height {
				let src = &raw[y * stride + 1..(y + 1) * stride];
				let out = &mut dst[y * width..(y + 1) * width];
				if bit_depth == 8 {
					if let Some((tr, tg, tb)) = trns_rgb {
						let (tr, tg, tb) = (tr as u8, tg as u8, tb as u8);
						for (px, &rgb) in out.iter_mut().zip(src.as_chunks::<3>().0) {
							let a = if rgb[0] == tr && rgb[1] == tg && rgb[2] == tb {
								0
							} else {
								255
							};
							*px = rgba_u32(rgb[0], rgb[1], rgb[2], a);
						}
					} else {
						for (px, &rgb) in out.iter_mut().zip(src.as_chunks::<3>().0) {
							*px = rgba_u32(rgb[0], rgb[1], rgb[2], 255);
						}
					}
				} else {
					for (px, &rgb16) in out.iter_mut().zip(src.as_chunks::<6>().0) {
						let a = if let Some((tr, tg, tb)) = trns_rgb {
							let r16 = u16::from_be_bytes([rgb16[0], rgb16[1]]);
							let g16 = u16::from_be_bytes([rgb16[2], rgb16[3]]);
							let b16 = u16::from_be_bytes([rgb16[4], rgb16[5]]);
							if r16 == tr && g16 == tg && b16 == tb {
								0
							} else {
								255
							}
						} else {
							255
						};
						// `png_set_strip_16` takes the high byte of each 16-bit
						// big-endian sample.
						*px = rgba_u32(rgb16[0], rgb16[2], rgb16[4], a);
					}
				}
			}
			true
		}
		// Grayscale (1/2/4/8/16-bit), optional tRNS gray key.
		0 => {
			OTHER_HITS.fetch_add(1, Relaxed);
			for y in 0..height {
				let src = &raw[y * stride + 1..(y + 1) * stride];
				let out = &mut dst[y * width..(y + 1) * width];
				match bit_depth {
					8 => {
						for (px, &v) in out.iter_mut().zip(src) {
							let a = if trns_gray == Some(u16::from(v)) {
								0
							} else {
								255
							};
							*px = rgba_u32(v, v, v, a);
						}
					}
					16 => {
						for (px, &g16) in out.iter_mut().zip(src.as_chunks::<2>().0) {
							let raw16 = u16::from_be_bytes([g16[0], g16[1]]);
							let a = if trns_gray == Some(raw16) { 0 } else { 255 };
							let v = g16[0];
							*px = rgba_u32(v, v, v, a);
						}
					}
					4 => {
						let mut x = 0usize;
						for &byte in src {
							for s in [byte >> 4, byte & 0x0F] {
								if x < width {
									let a = if trns_gray == Some(u16::from(s)) {
										0
									} else {
										255
									};
									let v = s * 17;
									out[x] = rgba_u32(v, v, v, a);
									x += 1;
								}
							}
						}
					}
					2 => {
						let mut x = 0usize;
						for &byte in src {
							for shift in [6u8, 4, 2, 0] {
								if x < width {
									let s = (byte >> shift) & 0x03;
									let a = if trns_gray == Some(u16::from(s)) {
										0
									} else {
										255
									};
									let v = s * 85;
									out[x] = rgba_u32(v, v, v, a);
									x += 1;
								}
							}
						}
					}
					1 => {
						let mut x = 0usize;
						for &byte in src {
							for shift in (0..8).rev() {
								if x < width {
									let s = (byte >> shift) & 1;
									let a = if trns_gray == Some(u16::from(s)) {
										0
									} else {
										255
									};
									let v = if s != 0 { 255 } else { 0 };
									out[x] = rgba_u32(v, v, v, a);
									x += 1;
								}
							}
						}
					}
					_ => return false,
				}
			}
			true
		}
		// Grayscale + Alpha (8-bit or 16-bit).
		4 => {
			OTHER_HITS.fetch_add(1, Relaxed);
			for y in 0..height {
				let src = &raw[y * stride + 1..(y + 1) * stride];
				let out = &mut dst[y * width..(y + 1) * width];
				if bit_depth == 8 {
					for (px, &ga) in out.iter_mut().zip(src.as_chunks::<2>().0) {
						*px = rgba_u32(ga[0], ga[0], ga[0], ga[1]);
					}
				} else {
					for (px, &ga16) in out.iter_mut().zip(src.as_chunks::<4>().0) {
						*px = rgba_u32(ga16[0], ga16[0], ga16[0], ga16[2]);
					}
				}
			}
			true
		}
		// 16-bit RGBA (`color_type == 6, bit_depth == 16`).
		6 => {
			OTHER_HITS.fetch_add(1, Relaxed);
			for y in 0..height {
				let src = &raw[y * stride + 1..(y + 1) * stride];
				let out = &mut dst[y * width..(y + 1) * width];
				for (px, &rgba16) in out.iter_mut().zip(src.as_chunks::<8>().0) {
					*px = rgba_u32(rgba16[0], rgba16[2], rgba16[4], rgba16[6]);
				}
			}
			true
		}
		_ => false,
	}
}

/// Decodes a PNG from `stream` into `(pixels_out, w_out, h_out, icon_out)`
/// without touching any out-parameters until the decode is guaranteed to
/// succeed (except clearing `*pixels_out = null` on entry, matching stock).
pub(super) unsafe fn decode_png_stream(
	g: &Globals,
	stream: *mut libc::FILE,
	pixels_out: *mut *mut u32,
	w_out: *mut u32,
	h_out: *mut u32,
	icon_out: *mut DmIcon,
	scratch: &mut PngReadScratch,
) -> DecodeOutcome {
	let mut sig = [0u8; 8];
	if !unsafe { read_exact(stream, &mut sig) } || sig != PNG_SIG {
		return DecodeOutcome::BadSig;
	}

	let mut hdr_buf = [0u8; 8];
	let mut crc_buf = [0u8; 4];

	// First chunk must be IHDR (13 bytes).
	if !unsafe { read_exact(stream, &mut hdr_buf) } {
		return DecodeOutcome::Fallback;
	}
	let ihdr_len = u32::from_be_bytes([hdr_buf[0], hdr_buf[1], hdr_buf[2], hdr_buf[3]]) as usize;
	let ihdr_ty: [u8; 4] = [hdr_buf[4], hdr_buf[5], hdr_buf[6], hdr_buf[7]];
	if ihdr_ty != *b"IHDR" || ihdr_len != 13 {
		return DecodeOutcome::Fallback;
	}
	let mut ihdr = [0u8; 13];
	if !unsafe { read_exact(stream, &mut ihdr) } || !unsafe { read_exact(stream, &mut crc_buf) } {
		return DecodeOutcome::Fallback;
	}
	if !verify_chunk_crc(&ihdr_ty, &ihdr, u32::from_be_bytes(crc_buf)) {
		return DecodeOutcome::Fallback;
	}

	let width = u32::from_be_bytes([ihdr[0], ihdr[1], ihdr[2], ihdr[3]]);
	let height = u32::from_be_bytes([ihdr[4], ihdr[5], ihdr[6], ihdr[7]]);
	let bit_depth = ihdr[8];
	let color_type = ihdr[9];
	let compression = ihdr[10];
	let filter_method = ihdr[11];
	let interlace = ihdr[12];

	if width == 0
		|| height == 0
		|| width > MAX_DIM
		|| height > MAX_DIM
		|| compression != 0
		|| filter_method != 0
		|| interlace != 0
	{
		return DecodeOutcome::Fallback;
	}

	let bits_per_pixel: usize = match (color_type, bit_depth) {
		(0, 1 | 2 | 4 | 8 | 16) | (3, 1 | 2 | 4 | 8) => usize::from(bit_depth),
		(2, 8 | 16) => usize::from(bit_depth) * 3,
		(4, 8 | 16) => usize::from(bit_depth) * 2,
		(6, 8 | 16) => usize::from(bit_depth) * 4,
		_ => return DecodeOutcome::Fallback,
	};

	let w = width as usize;
	let h = height as usize;
	let Some(row_bits) = w.checked_mul(bits_per_pixel) else {
		return DecodeOutcome::Fallback;
	};
	let row_bytes = row_bits.div_ceil(8);
	let Some(stride) = row_bytes.checked_add(1) else {
		return DecodeOutcome::Fallback;
	};
	let Some(raw_size) = h.checked_mul(stride) else {
		return DecodeOutcome::Fallback;
	};
	let Some(pixel_count) = w.checked_mul(h) else {
		return DecodeOutcome::Fallback;
	};
	let Some(pixel_bytes) = pixel_count.checked_mul(4) else {
		return DecodeOutcome::Fallback;
	};

	let mut has_plte = false;
	let mut palette = [[0u8; 3]; 256];
	let mut pal_alpha = [255u8; 256];
	let mut trns_gray: Option<u16> = None;
	let mut trns_rgb: Option<(u16, u16, u16)> = None;
	let mut has_desc = false;
	scratch.desc_buf.clear();

	let need_pixels = !pixels_out.is_null();
	let need_desc = !icon_out.is_null();

	// Read chunks before IDAT.
	let first_idat_len = loop {
		if !unsafe { read_exact(stream, &mut hdr_buf) } {
			return DecodeOutcome::Fallback;
		}
		let len = u32::from_be_bytes([hdr_buf[0], hdr_buf[1], hdr_buf[2], hdr_buf[3]]) as usize;
		let ty: [u8; 4] = [hdr_buf[4], hdr_buf[5], hdr_buf[6], hdr_buf[7]];
		if len > MAX_CHUNK_LEN {
			return DecodeOutcome::Fallback;
		}
		if ty == *b"IDAT" {
			break len;
		}
		if ty == *b"IEND" {
			return DecodeOutcome::Fallback;
		}

		// Read chunk payload + CRC.
		let interesting = matches!(&ty, b"PLTE" | b"tRNS")
			|| (need_desc && !has_desc && matches!(&ty, b"tEXt" | b"zTXt" | b"iTXt"));
		if interesting {
			scratch.chunk_buf.resize(len, 0);
			if !unsafe { read_exact(stream, &mut scratch.chunk_buf) }
				|| !unsafe { read_exact(stream, &mut crc_buf) }
			{
				return DecodeOutcome::Fallback;
			}
			if !verify_chunk_crc(&ty, &scratch.chunk_buf, u32::from_be_bytes(crc_buf)) {
				return DecodeOutcome::Fallback;
			}
			match &ty {
				b"PLTE" => {
					if len == 0 || len > 768 || !len.is_multiple_of(3) {
						return DecodeOutcome::Fallback;
					}
					for (i, &rgb) in scratch.chunk_buf.as_chunks::<3>().0.iter().enumerate() {
						palette[i] = rgb;
					}
					has_plte = true;
				}
				b"tRNS" => match color_type {
					3 => {
						if !has_plte || len > 256 {
							return DecodeOutcome::Fallback;
						}
						pal_alpha[..len].copy_from_slice(&scratch.chunk_buf);
					}
					0 => {
						if len != 2 {
							return DecodeOutcome::Fallback;
						}
						trns_gray = Some(u16::from_be_bytes([
							scratch.chunk_buf[0],
							scratch.chunk_buf[1],
						]));
					}
					2 => {
						if len != 6 {
							return DecodeOutcome::Fallback;
						}
						trns_rgb = Some((
							u16::from_be_bytes([scratch.chunk_buf[0], scratch.chunk_buf[1]]),
							u16::from_be_bytes([scratch.chunk_buf[2], scratch.chunk_buf[3]]),
							u16::from_be_bytes([scratch.chunk_buf[4], scratch.chunk_buf[5]]),
						));
					}
					_ => return DecodeOutcome::Fallback,
				},
				b"tEXt" => {
					if let Some(nul) = scratch.chunk_buf.iter().position(|&b| b == 0) {
						let key = &scratch.chunk_buf[..nul];
						if key == b"Description" || key == b"Comment" {
							scratch
								.desc_buf
								.extend_from_slice(&scratch.chunk_buf[nul + 1..]);
							has_desc = true;
						}
					}
				}
				b"zTXt" => {
					if let Some(nul) = scratch.chunk_buf.iter().position(|&b| b == 0) {
						let key = &scratch.chunk_buf[..nul];
						if key == b"Description" || key == b"Comment" {
							if nul + 2 > scratch.chunk_buf.len() || scratch.chunk_buf[nul + 1] != 0
							{
								return DecodeOutcome::Fallback;
							}
							if !scratch.inflate.decompress_vec(
								&scratch.chunk_buf[nul + 2..],
								&mut scratch.desc_buf,
								MAX_DESC_LEN,
							) {
								return DecodeOutcome::Fallback;
							}
							has_desc = true;
						}
					}
				}
				b"iTXt" => {
					if let Some(nul) = scratch.chunk_buf.iter().position(|&b| b == 0) {
						let key = &scratch.chunk_buf[..nul];
						if key == b"Description" || key == b"Comment" {
							return DecodeOutcome::Fallback;
						}
					}
				}
				_ => {}
			}
		} else {
			// Skip ancillary chunk payload + 4-byte CRC cleanly.
			let skip = (len as libc::c_long).saturating_add(4);
			if unsafe { libc::fseek(stream, skip, libc::SEEK_CUR) } != 0 {
				return DecodeOutcome::Fallback;
			}
		}
	};

	if !need_pixels {
		HEADER_ONLY_HITS.fetch_add(1, Relaxed);
		if !w_out.is_null() {
			unsafe { *w_out = width };
		}
		if !h_out.is_null() {
			unsafe { *h_out = height };
		}
		if need_desc && has_desc {
			unsafe {
				apply_dmi_description(
					g,
					icon_out,
					&scratch.desc_buf,
					&mut scratch.name_buf,
					&mut scratch.delays,
				);
			}
		}
		return DecodeOutcome::Ok;
	}

	if color_type == 3 && !has_plte {
		return DecodeOutcome::Fallback;
	}

	// Stream all IDAT chunks straight into `scratch.raw_scanlines`.
	if !scratch.inflate.reset() {
		return DecodeOutcome::Fallback;
	}
	scratch.raw_scanlines.resize(raw_size, 0);
	let mut raw_pos = 0usize;
	let mut stream_ended = false;
	let mut in_idat_run = true;
	let mut cur_len = first_idat_len;
	let mut cur_ty = *b"IDAT";

	loop {
		if cur_ty == *b"IDAT" {
			if !in_idat_run {
				// Non-consecutive IDAT chunk violates PNG spec; let stock
				// handle.
				return DecodeOutcome::Fallback;
			}
			scratch.chunk_buf.resize(cur_len, 0);
			if !unsafe { read_exact(stream, &mut scratch.chunk_buf) }
				|| !unsafe { read_exact(stream, &mut crc_buf) }
			{
				return DecodeOutcome::Fallback;
			}
			if !verify_chunk_crc(&cur_ty, &scratch.chunk_buf, u32::from_be_bytes(crc_buf)) {
				return DecodeOutcome::Fallback;
			}
			if !stream_ended {
				match scratch.inflate.push_chunk(
					&scratch.chunk_buf,
					&mut scratch.raw_scanlines,
					&mut raw_pos,
				) {
					Ok(ended) => stream_ended = ended,
					Err(()) => return DecodeOutcome::Fallback,
				}
			}
		} else if cur_ty == *b"IEND" {
			if cur_len != 0 || !unsafe { read_exact(stream, &mut crc_buf) } {
				return DecodeOutcome::Fallback;
			}
			if !verify_chunk_crc(&cur_ty, &[], u32::from_be_bytes(crc_buf)) {
				return DecodeOutcome::Fallback;
			}
			break;
		} else {
			in_idat_run = false;
			let skip = (cur_len as libc::c_long).saturating_add(4);
			if unsafe { libc::fseek(stream, skip, libc::SEEK_CUR) } != 0 {
				return DecodeOutcome::Fallback;
			}
		}

		if !unsafe { read_exact(stream, &mut hdr_buf) } {
			return DecodeOutcome::Fallback;
		}
		cur_len = u32::from_be_bytes([hdr_buf[0], hdr_buf[1], hdr_buf[2], hdr_buf[3]]) as usize;
		cur_ty = [hdr_buf[4], hdr_buf[5], hdr_buf[6], hdr_buf[7]];
		if cur_len > MAX_CHUNK_LEN {
			return DecodeOutcome::Fallback;
		}
	}

	if !stream_ended || raw_pos != raw_size {
		return DecodeOutcome::Fallback;
	}

	// Allocate the final RGBA8888 output buffer via `libc::malloc` (callers
	// `free` it).
	let out_ptr = unsafe { libc::malloc(pixel_bytes) } as *mut u32;
	if out_ptr.is_null() {
		return DecodeOutcome::Fallback;
	}
	let out_slice = unsafe { slice::from_raw_parts_mut(out_ptr, pixel_count) };
	if !unfilter_and_expand(
		g.level,
		color_type,
		bit_depth,
		w,
		h,
		row_bytes,
		&mut scratch.raw_scanlines,
		&palette,
		&pal_alpha,
		trns_gray,
		trns_rgb,
		out_slice,
	) {
		unsafe { libc::free(out_ptr.cast::<c_void>()) };
		return DecodeOutcome::Fallback;
	}

	// Commit all outputs only after full pixel decode succeeded.
	unsafe {
		*pixels_out = out_ptr;
		if !w_out.is_null() {
			*w_out = width;
		}
		if !h_out.is_null() {
			*h_out = height;
		}
		if need_desc && has_desc {
			apply_dmi_description(
				g,
				icon_out,
				&scratch.desc_buf,
				&mut scratch.name_buf,
				&mut scratch.delays,
			);
		}
	}
	DecodeOutcome::Ok
}

#[cfg(test)]
mod tests {
	use super::{
		paeth, rgba_u32, unfilter_and_expand, unfilter_rgba_row_into, unfilter_row_in_place,
	};
	use fearless_simd::Level;

	fn filter_row(filter: u8, cur: &[u8], prev: Option<&[u8]>, bpp: usize) -> Vec<u8> {
		let mut out = Vec::with_capacity(1 + cur.len());
		out.push(filter);
		for i in 0..cur.len() {
			let a = if i >= bpp { cur[i - bpp] } else { 0 };
			let b = prev.map_or(0, |p| p[i]);
			let c = if i >= bpp {
				prev.map_or(0, |p| p[i - bpp])
			} else {
				0
			};
			let pred = match filter {
				0 => 0,
				1 => a,
				2 => b,
				3 => ((u16::from(a) + u16::from(b)) >> 1) as u8,
				4 => paeth(a, b, c),
				_ => unreachable!(),
			};
			out.push(cur[i].wrapping_sub(pred));
		}
		out
	}

	#[test]
	fn unfilter_all_five_png_filters_roundtrip() {
		let level = Level::new();
		for &bpp in &[1usize, 2, 3, 4, 6, 8] {
			let row_len = bpp * 23;
			let prev: Vec<u8> = (0..row_len).map(|i| (i * 19 + 7) as u8).collect();
			let cur: Vec<u8> = (0..row_len).map(|i| (i * 37 + 13) as u8).collect();
			for filter in 0u8..=4 {
				// Row 0 (no prev)
				let f0 = filter_row(filter, &cur, None, bpp);
				let mut work = f0[1..].to_vec();
				assert!(unfilter_row_in_place(level, filter, &mut work, None, bpp));
				assert_eq!(work, cur, "row0 bpp={bpp} filter={filter}");

				// Row > 0 (with prev)
				let f1 = filter_row(filter, &cur, Some(&prev), bpp);
				let mut work = f1[1..].to_vec();
				assert!(unfilter_row_in_place(
					level,
					filter,
					&mut work,
					Some(&prev),
					bpp
				));
				assert_eq!(work, cur, "row1 bpp={bpp} filter={filter}");

				if bpp == 4 {
					let mut direct = vec![0u8; row_len];
					assert!(unfilter_rgba_row_into(
						level,
						filter,
						&f1[1..],
						&mut direct,
						Some(&prev),
					));
					assert_eq!(direct, cur, "direct rgba filter={filter}");
				}
			}
		}
	}

	#[test]
	fn expand_palette_rgb_gray_and_16bit_with_trns() {
		let level = Level::new();
		let mut pal = [[0u8; 3]; 256];
		pal[0] = [10, 20, 30];
		pal[1] = [40, 50, 60];
		let mut pal_a = [255u8; 256];
		pal_a[0] = 0;

		// 1-bit indexed, 3x1
		let mut raw1 = vec![0u8, 0b0100_0000];
		let mut dst = vec![0u32; 3];
		assert!(unfilter_and_expand(
			level, 3, 1, 3, 1, 1, &mut raw1, &pal, &pal_a, None, None, &mut dst
		));
		assert_eq!(dst, [
			rgba_u32(10, 20, 30, 0),
			rgba_u32(40, 50, 60, 255),
			rgba_u32(10, 20, 30, 0)
		]);

		// 16-bit RGB with tRNS (only exact 16-bit match becomes transparent,
		// not a different low byte with the same high byte!)
		let mut raw16 = vec![
			0u8, // filter None
			0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, // matches tRNS -> alpha 0
			0x12, 0x35, 0x56, 0x78, 0x9A, 0xBC, // differs in low byte -> alpha 255
		];
		let mut dst2 = vec![0u32; 2];
		assert!(unfilter_and_expand(
			level,
			2,
			16,
			2,
			1,
			12,
			&mut raw16,
			&pal,
			&pal_a,
			None,
			Some((0x1234, 0x5678, 0x9ABC)),
			&mut dst2,
		));
		assert_eq!(dst2, [
			rgba_u32(0x12, 0x56, 0x9A, 0),
			rgba_u32(0x12, 0x56, 0x9A, 255)
		]);
	}
}
