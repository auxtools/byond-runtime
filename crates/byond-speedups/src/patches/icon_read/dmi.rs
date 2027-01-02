// SPDX-License-Identifier: MPL-2.0

//! Zero-`sscanf` DMI `Description` / `Comment` metadata parser matching
//! `read_png` (`sub_575270` on 516.1687 Linux).

use super::Globals;
use crate::patches::icon_blend::{DmGraphic, DmIcon};
use std::{ffi::c_char, mem, ptr, slice};

/// Exact equivalent of BYOND's `dmi_key_cmp(a, b) == 0` (`sub_5750D0`):
/// strips non-ASCII-alphanumeric bytes from `input` and compares case-
/// insensitively against `expected_upper_alnum` (which is already uppercase
/// ASCII alphanumeric).
#[inline]
pub(super) fn dmi_key_eq(input: &[u8], expected_upper_alnum: &[u8]) -> bool {
	let mut idx = 0usize;
	for &b in input {
		let up = b.to_ascii_uppercase();
		if !up.is_ascii_alphanumeric() {
			continue;
		}
		if expected_upper_alnum.get(idx).copied() != Some(up) {
			return false;
		}
		idx += 1;
	}
	idx == expected_upper_alnum.len()
}

/// Parses a signed decimal integer matching `sscanf(s, "%d", &out)` when `out`
/// starts at `0`.
pub(super) fn parse_c_int(s: &[u8]) -> i32 {
	let mut i = 0usize;
	while i < s.len() && is_c_space(s[i]) {
		i += 1;
	}
	if i >= s.len() {
		return 0;
	}
	let neg = match s[i] {
		b'-' => {
			i += 1;
			true
		}
		b'+' => {
			i += 1;
			false
		}
		_ => false,
	};
	let start = i;
	let mut acc: u64 = 0;
	while i < s.len() && s[i].is_ascii_digit() {
		acc = acc
			.saturating_mul(10)
			.saturating_add(u64::from(s[i] - b'0'));
		i += 1;
	}
	if i == start {
		return 0;
	}
	if neg {
		if acc > i32::MAX as u64 {
			i32::MIN
		} else {
			-(acc as i32)
		}
	} else if acc >= i32::MAX as u64 {
		i32::MAX
	} else {
		acc as i32
	}
}

#[inline]
const fn is_c_space(b: u8) -> bool {
	matches!(b, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

/// Parses a DMI `state = ...` value into `out` (without trailing NUL),
/// matching `sub_575270`:
/// - if the value contains an opening `"` and a matching unescaped closing `"`,
///   decodes backslash escapes inside the quotes;
/// - otherwise trims leading and trailing ASCII whitespace.
pub(super) fn parse_state_name(val: &[u8], out: &mut Vec<u8>) {
	out.clear();
	if val.is_empty() {
		return;
	}
	if let Some(open) = val.iter().position(|&b| b == b'"') {
		let mut i = open + 1;
		while i < val.len() {
			let b = val[i];
			if b == b'\\' {
				if i + 1 < val.len() {
					out.push(val[i + 1]);
					i += 2;
				} else {
					out.push(b'\\');
					i += 1;
				}
			} else if b == b'"' {
				return;
			} else {
				out.push(b);
				i += 1;
			}
		}
		// Unclosed quote falls back to whitespace-trimmed raw value.
		out.clear();
	}
	let mut start = 0usize;
	while start < val.len() && is_c_space(val[start]) {
		start += 1;
	}
	let mut end = val.len();
	while end > start && is_c_space(val[end - 1]) {
		end -= 1;
	}
	out.extend_from_slice(&val[start..end]);
}

/// Extracts unsigned floating-point delay numbers matching `sub_575270`'s
/// digit/dot/exponent scanner + `strtod` -> `f32`.
pub(super) fn parse_delays(val: &[u8], out: &mut Vec<f32>) {
	out.clear();
	let mut i = 0usize;
	while i < val.len() {
		if !val[i].is_ascii_digit() {
			i += 1;
			continue;
		}
		let start = i;
		while i < val.len() && val[i].is_ascii_digit() {
			i += 1;
		}
		if i < val.len() && val[i] == b'.' {
			i += 1;
			while i < val.len() && val[i].is_ascii_digit() {
				i += 1;
			}
		}
		if i < val.len() && matches!(val[i], b'e' | b'E') {
			i += 1;
			if i < val.len() && matches!(val[i], b'+' | b'-') {
				i += 1;
			}
			while i < val.len() && val[i].is_ascii_digit() {
				i += 1;
			}
		}
		let tok = &val[start..i];
		// Every byte in `tok` is ASCII (`0-9`, `.`, `e`/`E`, `+`/`-`).
		let num = std::str::from_utf8(tok)
			.ok()
			.and_then(|s| s.parse::<f64>().ok())
			.unwrap_or(0.0);
		out.push(num as f32);
		if i < val.len() {
			i += 1;
		}
	}
}

/// Extracts hotspot integer tokens matching `sub_575270`. Returns `Some((x, y,
/// frame1))` only when exactly three non-negative integer tokens appear.
pub(super) fn parse_hotspot(val: &[u8]) -> Option<(i32, i32, i32)> {
	let mut nums = [0i32; 3];
	let mut count = 0usize;
	let mut i = 0usize;
	while i < val.len() {
		if !val[i].is_ascii_digit() {
			i += 1;
			continue;
		}
		let mut acc: u64 = 0;
		while i < val.len() && val[i].is_ascii_digit() {
			acc = acc
				.saturating_mul(10)
				.saturating_add(u64::from(val[i] - b'0'));
			i += 1;
		}
		if count < 3 {
			nums[count] = acc.min(i32::MAX as u64) as i32;
		}
		count += 1;
		if i < val.len() {
			i += 1;
		}
	}
	(count == 3).then_some((nums[0], nums[1], nums[2]))
}

/// Allocates a `libc::malloc`-owned NUL-terminated copy of `bytes` matching
/// `strdup`, so `DMIcon::clear` can `free` it safely.
unsafe fn dup_c_string(bytes: &[u8]) -> *mut c_char {
	let ptr = unsafe { libc::malloc(bytes.len() + 1) } as *mut u8;
	if ptr.is_null() {
		return ptr::null_mut();
	}
	if !bytes.is_empty() {
		unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len()) };
	}
	unsafe { *ptr.add(bytes.len()) = 0 };
	ptr.cast::<c_char>()
}

/// Applies DMI metadata from a PNG `Description` or `Comment` text chunk onto
/// `icon`, matching `sub_575270`.
pub(super) unsafe fn apply_dmi_description(
	g: &Globals,
	icon: *mut DmIcon,
	raw_text: &[u8],
	name_buf: &mut Vec<u8>,
	delays: &mut Vec<f32>,
) {
	// C string view stops at the first embedded NUL, matching libpng's `char*`.
	let text = raw_text.split(|&b| b == 0).next().unwrap_or(&[]);
	// SAFETY: caller passes a live `DMIcon*`.
	unsafe { (*icon).icon_type = 3 };
	if text.is_empty() {
		return;
	}

	let max_graphics = unsafe { (g.get_max_graphics)() };
	let mut saw_begin = false;
	let mut in_dmi = false;
	let mut cur_graphic: *mut DmGraphic = ptr::null_mut();
	let mut pos = 0usize;

	while pos < text.len() {
		let line_start = pos;
		let mut has_nl = false;
		while pos < text.len() {
			if text[pos] == b'\n' {
				has_nl = true;
				break;
			}
			pos += 1;
		}
		let line = &text[line_start..pos];
		if has_nl {
			pos += 1;
		}

		if !in_dmi {
			if dmi_key_eq(line, b"BEGINDMI") {
				if !has_nl {
					unsafe { (*icon).icon_type = 1 };
					return;
				}
				in_dmi = true;
				saw_begin = true;
			}
			continue;
		}

		if dmi_key_eq(line, b"ENDDMI") {
			break;
		}

		let Some(eq) = line.iter().position(|&b| b == b'=') else {
			continue;
		};
		let key = &line[..eq];
		let val = &line[eq + 1..];

		if dmi_key_eq(key, b"WIDTH") {
			if !val.is_empty() {
				let w = parse_c_int(val);
				if w > 0 {
					unsafe { (*icon).tile_width = w };
				}
			}
		} else if dmi_key_eq(key, b"HEIGHT") {
			if !val.is_empty() {
				let h = parse_c_int(val);
				if h > 0 {
					unsafe { (*icon).tile_height = h };
				}
			}
		} else if dmi_key_eq(key, b"STATE") {
			let cur_num = unsafe { (*icon).num_graphics };
			if max_graphics != 0 && max_graphics <= cur_num {
				continue;
			}
			parse_state_name(val, name_buf);
			let c_name = unsafe { dup_c_string(name_buf) };
			unsafe {
				(g.icon_alloc_graphics)(icon, cur_num + 1);
				let gp = (g.op_new)(mem::size_of::<DmGraphic>()) as *mut DmGraphic;
				(g.graphic_ctor)(gp, 1, 1, 0, 0);
				(*gp).name = c_name;
				*(*icon).graphics.add(cur_num as usize) = gp;
				(*icon).num_graphics = cur_num + 1;
				cur_graphic = gp;
			}
		} else if dmi_key_eq(key, b"DIRS") {
			if !cur_graphic.is_null() && !val.is_empty() {
				let dirs = parse_c_int(val);
				if dirs > 0 {
					unsafe { (g.graphic_resize)(cur_graphic, dirs, (*cur_graphic).frame_count, 1) };
				}
			}
		} else if dmi_key_eq(key, b"FRAMES") {
			if !cur_graphic.is_null() && !val.is_empty() {
				let frames = parse_c_int(val);
				if frames > 0 {
					unsafe { (g.graphic_resize)(cur_graphic, (*cur_graphic).dirs, frames, 1) };
				}
			}
		} else if dmi_key_eq(key, b"DELAY") {
			if !cur_graphic.is_null() && !val.is_empty() {
				parse_delays(val, delays);
				if !delays.is_empty() {
					let total = unsafe { (*cur_graphic).dirs * (*cur_graphic).frame_count };
					if total > 0 && unsafe { !(*cur_graphic).frames.is_null() } {
						let frames =
							unsafe { slice::from_raw_parts((*cur_graphic).frames, total as usize) };
						let n_delays = delays.len() as i32;
						let first = delays[0];
						for &fp in frames {
							let f_idx = unsafe { (*fp).frame };
							if f_idx >= 0 && f_idx < n_delays {
								unsafe { (*fp).delay = delays[f_idx as usize] };
							} else if f_idx >= n_delays {
								unsafe { (*fp).delay = first };
							}
						}
					}
				}
			}
		} else if dmi_key_eq(key, b"LOOP") {
			if !cur_graphic.is_null() {
				let lp = if val.is_empty() { 0 } else { parse_c_int(val) };
				unsafe { (*cur_graphic).loop_count = lp };
			}
		} else if dmi_key_eq(key, b"REWIND") {
			if !cur_graphic.is_null() {
				if !val.is_empty() && parse_c_int(val) != 0 {
					unsafe { (*cur_graphic).flags |= 1 };
				} else {
					unsafe { (*cur_graphic).flags &= !1 };
				}
			}
		} else if dmi_key_eq(key, b"MOVEMENT") {
			if !cur_graphic.is_null() {
				if !val.is_empty() && parse_c_int(val) != 0 {
					unsafe { (*cur_graphic).flags |= 2 };
				} else {
					unsafe { (*cur_graphic).flags &= !2 };
				}
			}
		} else if dmi_key_eq(key, b"HOTSPOT")
			&& !cur_graphic.is_null()
			&& let Some((x, y, frame1)) = parse_hotspot(val)
		{
			let tw = unsafe { (g.icon_tile_width)(icon) };
			let th = unsafe { (g.icon_tile_height)(icon) };
			let total = unsafe { (*cur_graphic).dirs * (*cur_graphic).frame_count };
			if x >= 0 && x < tw && y >= 0 && y < th && frame1 >= 1 && frame1 <= total {
				unsafe {
					let fp = *(*cur_graphic).frames.add((frame1 - 1) as usize);
					(*fp).hotspot = x + y * tw;
				}
			}
		}
	}

	if saw_begin {
		unsafe { (*icon).icon_type = 1 };
	} else {
		unsafe { (g.icon_clear)(icon) };
	}
}

#[cfg(test)]
mod tests {
	use super::{dmi_key_eq, parse_c_int, parse_delays, parse_hotspot, parse_state_name};

	#[test]
	fn dmi_key_matches_ignoring_case_and_punctuation() {
		assert!(dmi_key_eq(b"# BEGIN DMI\r", b"BEGINDMI"));
		assert!(dmi_key_eq(b"\twidth ", b"WIDTH"));
		assert!(dmi_key_eq(b"  State", b"STATE"));
		assert!(!dmi_key_eq(b"widths", b"WIDTH"));
		assert!(!dmi_key_eq(b"widt", b"WIDTH"));
	}

	#[test]
	fn parse_c_int_matches_sscanf_percent_d() {
		assert_eq!(parse_c_int(b" 32"), 32);
		assert_eq!(parse_c_int(b"\t-5abc"), -5);
		assert_eq!(parse_c_int(b" +12"), 12);
		assert_eq!(parse_c_int(b"abc"), 0);
		assert_eq!(parse_c_int(b""), 0);
	}

	#[test]
	fn parse_state_name_handles_quotes_escapes_and_unquoted_trim() {
		let mut buf = Vec::new();
		parse_state_name(br#" "floor\"1\\2" "#, &mut buf);
		assert_eq!(buf, br#"floor"1\2"#);

		parse_state_name(b" \"\"", &mut buf);
		assert_eq!(buf, b"");

		parse_state_name(b"  unquoted state \r\t", &mut buf);
		assert_eq!(buf, b"unquoted state");

		// Unclosed quote falls back to trimmed raw value.
		parse_state_name(b" \"unclosed ", &mut buf);
		assert_eq!(buf, b"\"unclosed");
	}

	#[test]
	fn parse_delays_and_hotspot_match_byond_scanners() {
		let mut delays = Vec::new();
		parse_delays(b" 1, 2.5, 0.25, 1e1", &mut delays);
		assert_eq!(delays, [1.0, 2.5, 0.25, 10.0]);

		assert_eq!(parse_hotspot(b" 4, 8, 1"), Some((4, 8, 1)));
		assert_eq!(parse_hotspot(b"4,8"), None);
		assert_eq!(parse_hotspot(b"4,8,1,2"), None);
	}
}
