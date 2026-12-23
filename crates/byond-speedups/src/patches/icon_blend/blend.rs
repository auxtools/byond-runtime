// SPDX-License-Identifier: MPL-2.0

//! State matching, frame resizing, clipping, and dispatch for `/icon/Blend`.

use super::{
	CLONES_SKIPPED, COL_HITS, ColMode, DmGraphic, DmIcon, FRAMES_BLENDED, Globals, ICON_HITS,
	IconMode, SORTS_SKIPPED, pixels,
};
use crate::patches::icon_extract::is_graphic_sorted;
use rustc_hash::FxHashMap;
use std::{ffi::CStr, ptr, slice, sync::atomic::Ordering::Relaxed};

#[inline]
unsafe fn graphic_name_bytes<'a>(g: *const DmGraphic) -> &'a [u8] {
	// SAFETY: `g` is a live `DMGraphic` whose `name` is null or a
	// NUL-terminated C string.
	unsafe {
		let ptr = (*g).name;
		if ptr.is_null() {
			b""
		} else {
			CStr::from_ptr(ptr).to_bytes()
		}
	}
}

#[inline]
unsafe fn ensure_sorted(globals: &Globals, g: *mut DmGraphic) {
	// SAFETY: caller passes a valid `DMGraphic*`.
	if unsafe { is_graphic_sorted(&*g) } {
		SORTS_SKIPPED.fetch_add(1, Relaxed);
	} else {
		unsafe { (globals.graphic_sort)(g) };
	}
}

enum SrcLookup<'a> {
	Linear(&'a [*mut DmGraphic]),
	Indexed {
		first: *mut DmGraphic,
		by_name: FxHashMap<(u8, &'a [u8]), *mut DmGraphic>,
		empty_by_move: [*mut DmGraphic; 2],
	},
}

impl<'a> SrcLookup<'a> {
	unsafe fn build(
		globals: &Globals,
		src_graphics: &'a [*mut DmGraphic],
		dst_count: usize,
	) -> Self {
		if src_graphics.len() <= 8 || dst_count <= 1 {
			return Self::Linear(src_graphics);
		}
		let mut by_name =
			FxHashMap::with_capacity_and_hasher(src_graphics.len(), Default::default());
		let mut empty_by_move = [ptr::null_mut(); 2];
		for &sg in src_graphics {
			// SAFETY: each entry in `src_graphics` is a valid `DMGraphic*`.
			unsafe {
				ensure_sorted(globals, sg);
				let mv = ((*sg).flags & 2) >> 1;
				let name = graphic_name_bytes(sg);
				// First matching state wins on exact match; last empty state
				// wins as the empty-name fallback, matching `sub_565860`.
				by_name.entry((mv, name)).or_insert(sg);
				if name.is_empty() {
					empty_by_move[mv as usize] = sg;
				}
			}
		}
		Self::Indexed {
			first: src_graphics[0],
			by_name,
			empty_by_move,
		}
	}

	unsafe fn find(&self, globals: &Globals, dst_name: &[u8], dst_move_bit: u8) -> *mut DmGraphic {
		match self {
			Self::Linear(src_graphics) => {
				let mut empty_fallback = ptr::null_mut();
				for &sg in *src_graphics {
					// SAFETY: each `sg` is a live `DMGraphic*`.
					unsafe {
						ensure_sorted(globals, sg);
						if ((*sg).flags & 2) != dst_move_bit {
							continue;
						}
						let name = graphic_name_bytes(sg);
						if name == dst_name {
							return sg;
						}
						if name.is_empty() {
							empty_fallback = sg;
						}
					}
				}
				if !empty_fallback.is_null() {
					empty_fallback
				} else {
					src_graphics[0]
				}
			}
			Self::Indexed {
				first,
				by_name,
				empty_by_move,
			} => {
				let mv = dst_move_bit >> 1;
				if let Some(&sg) = by_name.get(&(mv, dst_name)) {
					return sg;
				}
				let empty = empty_by_move[mv as usize];
				if !empty.is_null() { empty } else { *first }
			}
		}
	}
}

/// Resizes `dg` to cover `sg`'s dir and frame counts and replicates existing
/// frames into the new slots, matching `sub_565860` lines 191..304.
unsafe fn expand_graphic_if_needed(globals: &Globals, dg: *mut DmGraphic, sg: *const DmGraphic) {
	// SAFETY: caller passes live `DMGraphic` pointers.
	unsafe {
		let old_dirs = (*dg).dirs;
		let old_frames = (*dg).frame_count;
		let src_dirs = (*sg).dirs;
		let src_frames = (*sg).frame_count;

		if old_dirs >= src_dirs && old_frames >= src_frames {
			return;
		}
		let new_dirs = old_dirs.max(src_dirs);
		let new_frames = old_frames.max(src_frames);
		if old_frames < src_frames && old_frames <= 1 {
			(*dg).flags = ((*dg).flags & !1) | ((*sg).flags & 1);
		}
		(globals.graphic_resize)(dg, new_dirs, new_frames, 1);
		// `DMGraphic::resize` already sorts `dg`; double-check cheaply.
		ensure_sorted(globals, dg);

		let dirs = (*dg).dirs;
		let frames = (*dg).frame_count;
		let frame_ptrs = (*dg).frames;
		if frame_ptrs.is_null() {
			return;
		}

		if old_frames > 0 && old_dirs < dirs {
			for f in 0..old_frames {
				let base = (f * dirs) as usize;
				let src_f = *frame_ptrs.add(base);
				for d in old_dirs..dirs {
					let dst_f = *frame_ptrs.add(base + d as usize);
					(globals.frame_assign)(dst_f, src_f);
					(*dst_f).dir = d;
				}
			}
		}

		let start_frame = old_frames.max(0);
		if start_frame < frames && dirs > 0 {
			let total_old = start_frame * dirs;
			let mut src_cursor = 0;
			for f in start_frame..frames {
				let row_base = (f * dirs) as usize;
				for d in 0..dirs {
					let dst_f = *frame_ptrs.add(row_base + d as usize);
					let src_f = *frame_ptrs.add(src_cursor as usize);
					(globals.frame_assign)(dst_f, src_f);
					(*dst_f).frame = f;
					src_cursor += 1;
				}
				if src_cursor >= total_old {
					src_cursor = 0;
				}
			}
		}
	}
}

pub(super) unsafe fn blend_icon_icon(
	globals: &Globals,
	dst: *mut DmIcon,
	src: *mut DmIcon,
	mode: IconMode,
	x: i16,
	y: i16,
) -> i32 {
	if dst.is_null() || src.is_null() {
		return 0;
	}
	ICON_HITS.fetch_add(1, Relaxed);
	// SAFETY: `dst` and `src` are non-null `DMIcon` pointers passed by BYOND.
	unsafe {
		let dst_n = (*dst).num_graphics;
		let src_n = (*src).num_graphics;
		if dst_n <= 0 || src_n <= 0 || (*dst).graphics.is_null() || (*src).graphics.is_null() {
			return 1;
		}
		let dst_graphics = slice::from_raw_parts((*dst).graphics, dst_n as usize);
		let src_graphics = slice::from_raw_parts((*src).graphics, src_n as usize);
		let lookup = SrcLookup::build(globals, src_graphics, dst_graphics.len());

		let x0 = i32::from(x) - 1;
		let y_off = i32::from(y) - 1;
		let can_skip_transparent_src =
			matches!(mode, IconMode::Overlay | IconMode::Underlay | IconMode::Or);

		for &dg in dst_graphics {
			if dg.is_null() {
				continue;
			}
			ensure_sorted(globals, dg);
			let dst_name = graphic_name_bytes(dg);
			let dst_move = (*dg).flags & 2;
			let sg = lookup.find(globals, dst_name, dst_move);
			if sg.is_null() {
				continue;
			}

			expand_graphic_if_needed(globals, dg, sg);

			let d_frames = (*dg).frame_count;
			let d_dirs = (*dg).dirs;
			let s_frames = (*sg).frame_count;
			let s_dirs = (*sg).dirs;
			let d_arr = (*dg).frames;
			let s_arr = (*sg).frames;
			if d_frames <= 0
				|| d_dirs <= 0
				|| s_frames <= 0
				|| s_dirs <= 0
				|| d_arr.is_null()
				|| s_arr.is_null()
				|| d_frames.saturating_mul(d_dirs) > (*dg).num_frames
				|| s_frames.saturating_mul(s_dirs) > (*sg).num_frames
			{
				continue;
			}

			let mut sf_cursor = 0;
			for f_idx in 0..d_frames {
				let sf_idx = if sf_cursor >= s_frames {
					sf_cursor = 1;
					0
				} else {
					let cur = sf_cursor;
					sf_cursor += 1;
					cur
				};

				for d_idx in 0..d_dirs {
					let sd_idx = if d_idx < s_dirs { d_idx } else { 0 };
					let dst_frame = *d_arr.add((f_idx * d_dirs + d_idx) as usize);
					let src_frame = *s_arr.add((sf_idx * s_dirs + sd_idx) as usize);
					if dst_frame.is_null() || src_frame.is_null() {
						continue;
					}
					let dst_bits_ptr = (*dst_frame).pixbits;
					let src_bits_ptr = (*src_frame).pixbits;
					if dst_bits_ptr.is_null() || src_bits_ptr.is_null() {
						continue;
					}
					let dst_bits_ro = &*dst_bits_ptr;
					let src_bits = &*src_bits_ptr;
					if src_bits.pixels.is_null() {
						continue;
					}
					let dst_w = dst_bits_ro.width;
					let dst_h = dst_bits_ro.height;
					let src_w = src_bits.width;
					let src_h = src_bits.height;

					let mut copy_w = src_w;
					let mut copy_h = src_h;
					let mut dst_x = x0;
					let mut src_x = 0;
					let mut dst_y = (dst_h - src_h) - y_off;
					let mut src_y = 0;

					if dst_x < 0 {
						let skip = -dst_x;
						if copy_w <= skip {
							continue;
						}
						src_x = skip;
						copy_w -= skip;
						dst_x = 0;
					}
					if dst_y < 0 {
						let skip = -dst_y;
						if copy_h <= skip {
							continue;
						}
						src_y = skip;
						copy_h -= skip;
						dst_y = 0;
					}
					if dst_x >= dst_w || dst_y >= dst_h {
						continue;
					}
					if dst_x + copy_w > dst_w {
						copy_w = dst_w - dst_x;
					}
					if dst_y + copy_h > dst_h {
						copy_h = dst_h - dst_y;
					}
					if copy_w <= 0 || copy_h <= 0 {
						continue;
					}

					let src_row_start = src_bits.pixels.add((src_y * src_w + src_x) as usize);

					// When dst is shared (refcount > 1) and the blend mode
					// leaves dst untouched on alpha == 0, avoid a copy-on-write
					// clone if every overlapping source pixel is transparent.
					if can_skip_transparent_src
						&& dst_bits_ro.refcount > 1
						&& pixels::rect_all_transparent(
							src_row_start,
							copy_w as usize,
							copy_h as usize,
							src_w as usize,
						) {
						CLONES_SKIPPED.fetch_add(1, Relaxed);
						continue;
					}

					let cloned = (globals.pixbits_clone)(ptr::addr_of_mut!((*dst_frame).pixbits));
					let dst_bits_ptr = *cloned;
					let src_bits_ptr = (*src_frame).pixbits;
					if dst_bits_ptr.is_null() || src_bits_ptr.is_null() {
						continue;
					}
					let dst_bits = &*dst_bits_ptr;
					let src_bits_after = &*src_bits_ptr;
					if dst_bits.pixels.is_null() || src_bits_after.pixels.is_null() {
						continue;
					}
					let dst_ptr = dst_bits.pixels.add((dst_y * dst_w + dst_x) as usize);
					let src_ptr = src_bits_after.pixels.add((src_y * src_w + src_x) as usize);

					FRAMES_BLENDED.fetch_add(1, Relaxed);
					let aliased_shifted = ptr::eq(dst_bits, src_bits_after) && (x != 1 || y != 1);
					pixels::blend_icon_rect(
						mode,
						dst_ptr,
						src_ptr,
						copy_w as usize,
						copy_h as usize,
						dst_w as usize,
						src_w as usize,
						aliased_shifted,
					);
				}
			}
		}
		1
	}
}

pub(super) unsafe fn blend_icon_col(
	globals: &Globals,
	dst: *mut DmIcon,
	color: u32,
	mode: ColMode,
) -> i32 {
	if dst.is_null() {
		return 0;
	}
	let r = color as u8;
	let g = (color >> 8) as u8;
	let b = (color >> 16) as u8;
	let a = (color >> 24) as u8;

	match mode {
		ColMode::Add | ColMode::Sub => {
			if r == 0 && g == 0 && b == 0 && a == 0xFF {
				return 0;
			}
		}
		ColMode::Mult => {
			if color == 0xFFFF_FFFF {
				return 0;
			}
		}
		ColMode::Or | ColMode::Overlay | ColMode::Underlay => {
			if a == 0 {
				return 0;
			}
		}
	}

	COL_HITS.fetch_add(1, Relaxed);
	// SAFETY: `dst` is a non-null `DMIcon` pointer passed by BYOND.
	unsafe {
		let num_graphics = (*dst).num_graphics;
		if num_graphics <= 0 || (*dst).graphics.is_null() {
			return 1;
		}
		let graphics = slice::from_raw_parts((*dst).graphics, num_graphics as usize);
		let clear_on_zero_alpha =
			a == 0 && matches!(mode, ColMode::Add | ColMode::Sub | ColMode::Mult);

		for &gr in graphics {
			if gr.is_null() {
				continue;
			}
			let num_frames = (*gr).num_frames;
			if num_frames <= 0 || (*gr).frames.is_null() {
				continue;
			}
			let frames = slice::from_raw_parts((*gr).frames, num_frames as usize);
			for &frame in frames {
				if frame.is_null() {
					continue;
				}
				if clear_on_zero_alpha {
					(globals.pixbits_clear)(ptr::addr_of_mut!((*frame).pixbits));
					FRAMES_BLENDED.fetch_add(1, Relaxed);
					continue;
				}
				let cloned = (globals.pixbits_clone)(ptr::addr_of_mut!((*frame).pixbits));
				if (*cloned).is_null() {
					continue;
				}
				let bits = &*(*cloned);
				let count = bits.pixel_count;
				if count <= 0 || bits.pixels.is_null() {
					continue;
				}
				FRAMES_BLENDED.fetch_add(1, Relaxed);
				let buf = slice::from_raw_parts_mut(bits.pixels, count as usize);
				pixels::blend_col_slice(mode, buf, color);
			}
		}
		1
	}
}

#[cfg(test)]
mod tests {
	use super::{DmGraphic, DmIcon, Globals, IconMode, blend_icon_icon};
	use crate::{
		code::Mode,
		patches::icon_blend::{DmFrame, PixBits},
	};
	use std::ptr;

	unsafe extern "C" fn stub_sort(_: *mut DmGraphic) -> i32 {
		0
	}
	unsafe extern "C" fn stub_resize(_: *mut DmGraphic, _: i32, _: i32, _: i8) -> i32 {
		0
	}
	unsafe extern "C" fn stub_assign(dst: *mut DmFrame, _: *const DmFrame) -> *mut DmFrame {
		dst
	}
	unsafe extern "C" fn stub_clone(pb: *mut *mut PixBits) -> *mut *mut PixBits {
		pb
	}
	unsafe extern "C" fn stub_clear(_: *mut *mut PixBits) -> *mut u8 {
		ptr::null_mut()
	}
	unsafe extern "C" fn stub_copy_ctor(_: *mut DmIcon, _: *const DmIcon) {}
	unsafe extern "C" fn stub_dtor(_: *mut DmIcon) {}

	fn dummy_globals() -> Globals {
		Globals {
			mode: Mode::On,
			graphic_sort: stub_sort,
			graphic_resize: stub_resize,
			frame_assign: stub_assign,
			pixbits_clone: stub_clone,
			pixbits_clear: stub_clear,
			icon_copy_ctor: stub_copy_ctor,
			icon_dtor: stub_dtor,
		}
	}

	#[test]
	fn blend_icon_icon_skips_empty_source_state_without_crashing() {
		let g = dummy_globals();
		let mut dst_px = [0xFF00_00FFu32; 4];
		let mut dst_pb = PixBits {
			pixels: dst_px.as_mut_ptr(),
			width: 2,
			height: 2,
			pixel_count: 4,
			bounds_lo: 0,
			bounds_hi: 0,
			has_bounds: 0,
			_pad: [0; 3],
			refcount: 1,
		};
		let mut dst_frame = DmFrame {
			pixbits: &mut dst_pb,
			hotspot: -1,
			unk8: 0,
			unk_c: 0,
			has_unk_c: 0,
			_pad: [0; 3],
			dir: 0,
			frame: 0,
			delay: 1.0,
		};
		let mut dst_frames = [&mut dst_frame as *mut DmFrame];
		let mut dst_gr = DmGraphic {
			frames: dst_frames.as_mut_ptr(),
			num_frames: 1,
			dirs: 1,
			frame_count: 1,
			flags: 0,
			_pad: [0; 3],
			name: ptr::null_mut(),
			loop_count: 0,
			index: 0,
		};
		let mut dst_graphics = [&mut dst_gr as *mut DmGraphic];
		let mut dst_icon = DmIcon {
			icon_type: 1,
			has_size_flag: 1,
			unk5: 0,
			_pad: [0; 2],
			graphics: dst_graphics.as_mut_ptr(),
			num_graphics: 1,
			tile_width: 2,
			tile_height: 2,
			refcount: 1,
		};

		// Empty source graphic: 0 frames, null `frames` pointer.
		let mut src_gr = DmGraphic {
			frames: ptr::null_mut(),
			num_frames: 0,
			dirs: 0,
			frame_count: 0,
			flags: 0,
			_pad: [0; 3],
			name: ptr::null_mut(),
			loop_count: 0,
			index: 0,
		};
		let mut src_graphics = [&mut src_gr as *mut DmGraphic];
		let mut src_icon = DmIcon {
			icon_type: 1,
			has_size_flag: 1,
			unk5: 0,
			_pad: [0; 2],
			graphics: src_graphics.as_mut_ptr(),
			num_graphics: 1,
			tile_width: 2,
			tile_height: 2,
			refcount: 1,
		};

		let ret =
			unsafe { blend_icon_icon(&g, &mut dst_icon, &mut src_icon, IconMode::Overlay, 1, 1) };
		assert_eq!(ret, 1);
		assert_eq!(dst_px, [0xFF00_00FFu32; 4]);
	}
}
