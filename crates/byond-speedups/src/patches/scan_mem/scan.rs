// SPDX-License-Identifier: MPL-2.0

//! Read-only parallel table scanners, persistent worker pool, and game-thread
//! erasure applier for `BYOND_SPEEDUPS_SCAN_MEM` (516.1687 Linux).

use crate::byond::{NO_ID, TAG_LIST, read, write};
use parking_lot::{Condvar, Mutex};
use std::{
	cell::UnsafeCell,
	sync::{
		Arc,
		atomic::{AtomicUsize, Ordering},
	},
	thread::{self, JoinHandle},
};

/// Packed 8-byte BYOND `Value` (`u8 tag` + 3 padding bytes in `tag_word`,
/// `u32 data` at `+4`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RawValue {
	pub tag_word: u32,
	pub data: u32,
}

impl RawValue {
	#[inline]
	pub const fn tag(self) -> u8 {
		self.tag_word as u8
	}

	#[inline]
	pub const fn is_zero(self) -> bool {
		self.tag_word == 0 && self.data == 0
	}
}

/// Value being erased plus BYOND's 256-byte canonical tag class lookup table.
#[derive(Clone, Copy)]
pub(crate) struct ScanTarget {
	pub tag: u8,
	pub data: u32,
	pub tag_class: [u8; 256],
}

impl ScanTarget {
	#[inline]
	pub(crate) fn matches(&self, val: RawValue) -> bool {
		val.data == self.data && self.tag_class[val.tag() as usize] == self.tag
	}
}

/// Read-only view of one BYOND pointer table (`T **ptr`, `u32 count`).
#[derive(Clone, Copy, Default)]
pub(crate) struct TableSlice {
	pub ptr: usize,
	pub count: usize,
}

impl TableSlice {
	#[inline]
	pub(crate) fn len(self) -> usize {
		if self.ptr == 0 { 0 } else { self.count }
	}
}

/// Snapshot of all Part 2 table roots for one `scan_mem` call.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScanTables {
	pub atom_b: TableSlice,
	pub atom_a: TableSlice,
	pub area: TableSlice,
	pub datum: TableSlice,
	pub image: TableSlice,
	pub list: TableSlice,
	pub alist: TableSlice,
	pub move_cache: TableSlice,
	pub filter_handle: TableSlice,
	pub turf_var_table: usize,
	pub turf_var_buckets: usize,
}

/// Chunk granularity per wave. Production uses coarse chunks to amortize
/// atomic steals; unit tests use small chunks to force multi-thread work
/// stealing on tiny synthetic tables.
#[derive(Clone, Copy)]
pub(crate) struct ChunkConfig {
	pub wave1: usize,
	pub wave2: usize,
	pub wave3: usize,
}

impl ChunkConfig {
	pub const PRODUCTION: Self = Self {
		wave1: 2048,
		wave2: 2048,
		wave3: 512,
	};
}

/// A match collected by a read-only worker (or inline stage) for application
/// on the game thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hit {
	/// Plain 8-byte `Value` slot that only needs zeroing and a refcount
	/// decrement (VarBlocks, `image+52` Values, `alist` value-only hits,
	/// pending queues, move cache, filter handle, turf vars).
	ValueSlot(usize),
	/// Value inside a `/list`'s `assoc_part` tree. Kept distinct from
	/// `ValueSlot` only so `check` mode knows not to assert its address stays
	/// zero when the same list also detaches an assoc key (RB-tree 2-child
	/// deletion swaps `(key, val)` with the successor node).
	ListAssocValue { slot: usize, list_ptr: usize },
	/// Read-only `u32` list ID match inside `image+52` (`sub_2FAEC0` checks
	/// stack copies and never writes back to `image+52`).
	ImageListId,
	/// Vector element match inside a `/list`. Zeroes `*slot`, decrements
	/// refcount, detaches any matching assoc key (preserving the original
	/// pre-zeroed proxy tag), and pushes the detached node onto
	/// `pending_destructor_queue_a`.
	ListVector { list_ptr: usize, slot: usize },
	/// An `/alist` with at least one matching key. Applied on the game thread
	/// using BYOND's exact in-order `assoc_tree_min`/`successor`/`remove` loop
	/// so both vals and keys are cleared in stock order.
	AlistFull {
		alist_ptr: usize,
		total_hits: u32,
		key_hits: u32,
	},
}

impl Hit {
	#[inline]
	pub(crate) const fn decrement_count(self) -> u32 {
		match self {
			Self::ValueSlot(_)
			| Self::ListAssocValue { .. }
			| Self::ImageListId
			| Self::ListVector { .. } => 1,
			Self::AlistFull { total_hits, .. } => total_hits,
		}
	}
}

/// Game-thread callbacks needed to mutate `/list` and `/alist` assoc trees and
/// push detached nodes onto `pending_destructor_queue_a`.
#[derive(Clone, Copy)]
pub(crate) struct ApplyOps {
	pub assoc_tree_find: unsafe extern "C" fn(usize, u32, u32) -> usize,
	pub assoc_tree_detach: unsafe extern "C" fn(usize, usize) -> usize,
	pub assoc_tree_remove: unsafe extern "C" fn(usize, *mut usize) -> usize,
	pub assoc_tree_min: unsafe extern "C" fn(usize) -> usize,
	pub assoc_tree_successor: unsafe extern "C" fn(usize) -> usize,
	pub pending_destructor_queue_a: usize,
}

// 516.1687 Linux struct field offsets, verified in IDA on `scan_mem`
// (`0x3775A0`), `sub_2FAEC0`, `sub_3774B0`, `sub_2D9C40`, `sub_2FF880`, and
// `sub_2E7660`.
const ATOM_VAR_PTR_OFF: usize = 0x30;
const ATOM_VAR_COUNT_OFF: usize = 0x34;
const AREA_VAR_PTR_OFF: usize = 0x28;
const AREA_VAR_COUNT_OFF: usize = 0x2C;
const DATUM_VAR_PTR_OFF: usize = 0x04;
const DATUM_VAR_COUNT_OFF: usize = 0x08;
const IMAGE_VAR_PTR_OFF: usize = 0x08;
const IMAGE_VAR_COUNT_OFF: usize = 0x0C;
const IMAGE_EXTRA_PTR_OFF: usize = 0x34;
const IMAGE_EXTRA_ACTIVE_OFF: usize = 0x108;
const IMAGE_EXTRA_VALUE_OFFS: [usize; 3] = [0x74, 0x7C, 0x84];
const IMAGE_EXTRA_LIST_ID_OFFS: [usize; 5] = [0xF0, 0xEC, 0xF4, 0xF8, 0xFC];
const LIST_VEC_PTR_OFF: usize = 0x00;
const LIST_ASSOC_PTR_OFF: usize = 0x04;
const LIST_VEC_LEN_OFF: usize = 0x0C;
const ASSOC_VAL_OFF: usize = 0x08;
const ASSOC_LEFT_OFF: usize = 0x10;
const ASSOC_RIGHT_OFF: usize = 0x14;
const MOVE_CACHE_HEAD_OFF: usize = 0x0C;
const MOVE_CACHE_NODE_NEXT_OFF: usize = 0x0C;
const MOVE_CACHE_NODE_VAL_OFF: usize = 0x1C;
const TURF_VAR_NEXT_OFF: usize = 0x04;
const TURF_VAR_PTR_OFF: usize = 0x08;
const TURF_VAR_COUNT_OFF: usize = 0x0C;

#[inline]
unsafe fn prefetch_read(addr: usize) {
	#[cfg(target_arch = "x86")]
	if addr != 0 {
		// SAFETY: SSE prefetch is a pure architectural hint;
		// `target-cpu=pentium4`.
		unsafe {
			std::arch::x86::_mm_prefetch(addr as *const i8, std::arch::x86::_MM_HINT_T0);
		}
	}
	#[cfg(not(target_arch = "x86"))]
	let _ = addr;
}

/// Scans a 16-byte-stride `VarBlock` in descending order (matching stock
/// `scan_mem`), returning the number of matching slots pushed.
#[inline]
unsafe fn scan_var_block(
	var_array: usize,
	var_count: u16,
	chunk_id: u32,
	target: &ScanTarget,
	out: &mut Vec<(u32, Hit)>,
) -> usize {
	if var_count == 0 || var_array == 0 {
		return 0;
	}
	let mut hits = 0usize;
	let mut slot = var_array + (usize::from(var_count) - 1) * 16 + 8;
	for _ in 0..usize::from(var_count) {
		let val = unsafe { read::<RawValue>(slot) };
		if target.matches(val) {
			out.push((chunk_id, Hit::ValueSlot(slot)));
			hits += 1;
		}
		slot = slot.wrapping_sub(16);
	}
	hits
}

/// Scans `table[lo..hi]` in descending order for VarBlock-bearing objects.
#[inline]
unsafe fn scan_var_table_range(
	table: TableSlice,
	range: (usize, usize),
	var_offs: (usize, usize),
	chunk_id: u32,
	target: &ScanTarget,
	out: &mut Vec<(u32, Hit)>,
) -> usize {
	let (lo, hi) = range;
	let (var_ptr_off, var_count_off) = var_offs;
	let mut hits = 0usize;
	let mut i = hi;
	while i > lo {
		i -= 1;
		let obj = unsafe { read::<usize>(table.ptr + i * 4) };
		if i > lo + 1 {
			let next_obj = unsafe { read::<usize>(table.ptr + (i - 2) * 4) };
			unsafe { prefetch_read(next_obj) };
		}
		if obj == 0 {
			continue;
		}
		let var_count = unsafe { read::<u16>(obj + var_count_off) };
		if var_count == 0 {
			continue;
		}
		let var_array = unsafe { read::<usize>(obj + var_ptr_off) };
		hits += unsafe { scan_var_block(var_array, var_count, chunk_id, target, out) };
	}
	hits
}

/// Scans `image_table[lo..hi]` in descending order (VarBlock + `image+52`).
unsafe fn scan_image_table_range(
	table: TableSlice,
	range: (usize, usize),
	chunk_id: u32,
	target: &ScanTarget,
	out: &mut Vec<(u32, Hit)>,
) -> usize {
	let (lo, hi) = range;
	let check_list_ids = target.tag == TAG_LIST && target.data != NO_ID;
	let mut hits = 0usize;
	let mut i = hi;
	while i > lo {
		i -= 1;
		let img = unsafe { read::<usize>(table.ptr + i * 4) };
		if img == 0 {
			continue;
		}
		let var_count = unsafe { read::<u16>(img + IMAGE_VAR_COUNT_OFF) };
		if var_count != 0 {
			let var_array = unsafe { read::<usize>(img + IMAGE_VAR_PTR_OFF) };
			hits += unsafe { scan_var_block(var_array, var_count, chunk_id, target, out) };
		}
		let extra = unsafe { read::<usize>(img + IMAGE_EXTRA_PTR_OFF) };
		if extra != 0 && unsafe { read::<u8>(extra + IMAGE_EXTRA_ACTIVE_OFF) } != 0 {
			for off in IMAGE_EXTRA_VALUE_OFFS {
				let slot = extra + off;
				let val = unsafe { read::<RawValue>(slot) };
				if target.matches(val) {
					out.push((chunk_id, Hit::ValueSlot(slot)));
					hits += 1;
				}
			}
			if check_list_ids {
				for off in IMAGE_EXTRA_LIST_ID_OFFS {
					let id = unsafe { read::<u32>(extra + off) };
					if id == target.data {
						out.push((chunk_id, Hit::ImageListId));
						hits += 1;
					}
				}
			}
		}
	}
	hits
}

/// Preorder walk of a `/list`'s `assoc_part` RB-tree matching
/// `assoc_tree_scan_values` (`0x40FA50`), checking only `node->val` (`+0x08`).
unsafe fn scan_list_assoc_values(
	list_ptr: usize,
	root: usize,
	chunk_id: u32,
	target: &ScanTarget,
	stack: &mut Vec<usize>,
	out: &mut Vec<(u32, Hit)>,
) -> usize {
	stack.clear();
	let mut cur = root;
	let mut hits = 0usize;
	loop {
		while cur != 0 {
			let slot = cur + ASSOC_VAL_OFF;
			let val = unsafe { read::<RawValue>(slot) };
			if target.matches(val) {
				out.push((chunk_id, Hit::ListAssocValue { slot, list_ptr }));
				hits += 1;
			}
			let right = unsafe { read::<usize>(cur + ASSOC_RIGHT_OFF) };
			if right != 0 {
				stack.push(right);
			}
			cur = unsafe { read::<usize>(cur + ASSOC_LEFT_OFF) };
		}
		match stack.pop() {
			Some(next) => cur = next,
			None => return hits,
		}
	}
}

/// Scans `list_table[lo..hi]` in descending order (`assoc_part` values first,
/// then `vector_part` descending).
unsafe fn scan_list_table_range(
	table: TableSlice,
	range: (usize, usize),
	chunk_id: u32,
	target: &ScanTarget,
	stack: &mut Vec<usize>,
	out: &mut Vec<(u32, Hit)>,
) -> usize {
	let (lo, hi) = range;
	let mut hits = 0usize;
	let mut i = hi;
	while i > lo {
		i -= 1;
		let list_ptr = unsafe { read::<usize>(table.ptr + i * 4) };
		if i > lo + 1 {
			let next_list = unsafe { read::<usize>(table.ptr + (i - 2) * 4) };
			unsafe { prefetch_read(next_list) };
		}
		if list_ptr == 0 {
			continue;
		}
		let assoc_root = unsafe { read::<usize>(list_ptr + LIST_ASSOC_PTR_OFF) };
		if assoc_root != 0 {
			hits += unsafe {
				scan_list_assoc_values(list_ptr, assoc_root, chunk_id, target, stack, out)
			};
		}
		let vec_len = unsafe { read::<u32>(list_ptr + LIST_VEC_LEN_OFF) } as usize;
		if vec_len == 0 {
			continue;
		}
		let vec_ptr = unsafe { read::<usize>(list_ptr + LIST_VEC_PTR_OFF) };
		if vec_ptr == 0 {
			continue;
		}
		let mut j = vec_len;
		while j > 0 {
			j -= 1;
			let slot = vec_ptr + j * 8;
			let val = unsafe { read::<RawValue>(slot) };
			if target.matches(val) {
				out.push((chunk_id, Hit::ListVector { list_ptr, slot }));
				hits += 1;
			}
		}
	}
	hits
}

/// Scans `alist_table[lo..hi]` in descending order. Emits `ValueSlot` for
/// value-only alists and `AlistFull` whenever any node's key matches.
unsafe fn scan_alist_table_range(
	table: TableSlice,
	range: (usize, usize),
	chunk_id: u32,
	target: &ScanTarget,
	stack: &mut Vec<usize>,
	out: &mut Vec<(u32, Hit)>,
) -> usize {
	let (lo, hi) = range;
	let mut hits = 0usize;
	let mut i = hi;
	while i > lo {
		i -= 1;
		let alist_ptr = unsafe { read::<usize>(table.ptr + i * 4) };
		if alist_ptr == 0 {
			continue;
		}
		let root = unsafe { read::<usize>(alist_ptr) };
		if root == 0 {
			continue;
		}
		// Iterative in-order walk matches `sub_3774B0`'s `assoc_tree_min` /
		// `assoc_tree_successor` order.
		stack.clear();
		let start_len = out.len();
		let mut local_hits = 0u32;
		let mut key_hits = 0u32;
		let mut cur = root;
		loop {
			while cur != 0 {
				stack.push(cur);
				cur = unsafe { read::<usize>(cur + ASSOC_LEFT_OFF) };
			}
			let Some(node) = stack.pop() else {
				break;
			};
			let val_slot = node + ASSOC_VAL_OFF;
			let val = unsafe { read::<RawValue>(val_slot) };
			if target.matches(val) {
				if key_hits == 0 {
					out.push((chunk_id, Hit::ValueSlot(val_slot)));
				}
				local_hits += 1;
			}
			let key = unsafe { read::<RawValue>(node) };
			if target.matches(key) {
				key_hits += 1;
				local_hits += 1;
			}
			cur = unsafe { read::<usize>(node + ASSOC_RIGHT_OFF) };
		}
		if key_hits > 0 {
			out.truncate(start_len);
			out.push((chunk_id, Hit::AlistFull {
				alist_ptr,
				total_hits: local_hits,
				key_hits,
			}));
		}
		hits += local_hits as usize;
	}
	hits
}

/// Scans `turf_var_table[lo..hi]` in descending bucket order (`sub_2E7660`).
unsafe fn scan_turf_var_range(
	table_ptr: usize,
	range: (usize, usize),
	chunk_id: u32,
	target: &ScanTarget,
	out: &mut Vec<(u32, Hit)>,
) -> usize {
	let (lo, hi) = range;
	let mut hits = 0usize;
	let mut b = hi;
	while b > lo {
		b -= 1;
		let mut node = unsafe { read::<usize>(table_ptr + b * 4) };
		while node != 0 {
			let var_count = unsafe { read::<u16>(node + TURF_VAR_COUNT_OFF) };
			if var_count != 0 {
				let var_array = unsafe { read::<usize>(node + TURF_VAR_PTR_OFF) };
				hits += unsafe { scan_var_block(var_array, var_count, chunk_id, target, out) };
			}
			node = unsafe { read::<usize>(node + TURF_VAR_NEXT_OFF) };
		}
	}
	hits
}

/// Read-only scan of Stages 8, 9, and 10 (`pending_destructor_queue_a`,
/// `pending_destructor_queue_b`, `move_cache_table`, and 1687
/// `filter_handle_table`). Small enough to stay on the game thread.
pub(crate) unsafe fn scan_inline_stages(
	tables: &ScanTables,
	queue_a_head: usize,
	queue_b_head: usize,
	target: &ScanTarget,
	out: &mut Vec<(u32, Hit)>,
) {
	// Stage 8a: `pending_destructor_queue_a` (val at +0x08, next at +0x10).
	let mut k = queue_a_head;
	while k != 0 {
		let slot = k + ASSOC_VAL_OFF;
		let val = unsafe { read::<RawValue>(slot) };
		if target.matches(val) {
			out.push((0, Hit::ValueSlot(slot)));
		}
		k = unsafe { read::<usize>(k + ASSOC_LEFT_OFF) };
	}

	// Stage 8b: `pending_destructor_queue_b` (key at +0x00, val at +0x08, next
	// at +0x10).
	let mut m = queue_b_head;
	while m != 0 {
		let key = unsafe { read::<RawValue>(m) };
		if target.matches(key) {
			out.push((1, Hit::ValueSlot(m)));
		}
		let val_slot = m + ASSOC_VAL_OFF;
		let val = unsafe { read::<RawValue>(val_slot) };
		if target.matches(val) {
			out.push((1, Hit::ValueSlot(val_slot)));
		}
		m = unsafe { read::<usize>(m + ASSOC_LEFT_OFF) };
	}

	// Stage 9: `move_cache_table` (`sub_2D9C40`, ascending `0..count`).
	let mc_len = tables.move_cache.len();
	for i in 0..mc_len {
		let entry = unsafe { read::<usize>(tables.move_cache.ptr + i * 4) };
		if entry == 0 {
			continue;
		}
		let mut node = unsafe { read::<usize>(entry + MOVE_CACHE_HEAD_OFF) };
		while node != 0 {
			let slot = node + MOVE_CACHE_NODE_VAL_OFF;
			let val = unsafe { read::<RawValue>(slot) };
			if target.matches(val) {
				out.push((2, Hit::ValueSlot(slot)));
			}
			node = unsafe { read::<usize>(node + MOVE_CACHE_NODE_NEXT_OFF) };
		}
	}

	// Stage 10 (1687 only): `filter_handle_table` (`sub_2FF880`, descending).
	let mut f = tables.filter_handle.len();
	while f > 0 {
		f -= 1;
		let entry = unsafe { read::<usize>(tables.filter_handle.ptr + f * 4) };
		if entry == 0 {
			continue;
		}
		let val = unsafe { read::<RawValue>(entry) };
		if target.matches(val) {
			out.push((3, Hit::ValueSlot(entry)));
		}
	}
}

/// Applies collected hits on the game thread in chunk-id order, decrementing
/// `remaining_rc` and stopping the instant it hits 0.
pub(crate) unsafe fn apply_hits(
	ops: &ApplyOps,
	hits: &mut [(u32, Hit)],
	remaining_rc: &mut u32,
	target: &ScanTarget,
) {
	if hits.is_empty() || *remaining_rc == 0 {
		return;
	}
	// Stable sort preserves exact descending in-chunk order (including
	// `ListAssocValue` before `ListVector` for every list).
	hits.sort_by_key(|(chunk_id, _)| *chunk_id);
	for &(_, hit) in hits.iter() {
		if *remaining_rc == 0 {
			return;
		}
		match hit {
			Hit::ValueSlot(slot) | Hit::ListAssocValue { slot, .. } => {
				unsafe { write::<RawValue>(slot, RawValue::default()) };
				*remaining_rc -= 1;
			}
			Hit::ImageListId => {
				*remaining_rc -= 1;
			}
			Hit::ListVector { list_ptr, slot } => {
				let orig = unsafe { read::<RawValue>(slot) };
				unsafe { write::<RawValue>(slot, RawValue::default()) };
				*remaining_rc -= 1;
				let assoc_root = unsafe { read::<usize>(list_ptr + LIST_ASSOC_PTR_OFF) };
				if assoc_root != 0 {
					let node =
						unsafe { (ops.assoc_tree_find)(assoc_root, orig.tag_word, orig.data) };
					if node != 0 {
						let detached =
							unsafe { (ops.assoc_tree_detach)(list_ptr + LIST_ASSOC_PTR_OFF, node) };
						if detached != 0 {
							unsafe { write::<RawValue>(detached, RawValue::default()) };
							let head = unsafe { read::<usize>(ops.pending_destructor_queue_a) };
							unsafe {
								write::<usize>(detached + ASSOC_LEFT_OFF, head);
								write::<usize>(ops.pending_destructor_queue_a, detached);
							}
						}
					}
				}
			}
			Hit::AlistFull { alist_ptr, .. } => unsafe {
				apply_alist_full(ops, alist_ptr, remaining_rc, target);
			},
		}
	}
}

unsafe fn apply_alist_full(
	ops: &ApplyOps,
	alist_ptr: usize,
	remaining_rc: &mut u32,
	target: &ScanTarget,
) {
	let root = unsafe { read::<usize>(alist_ptr) };
	let mut cur = unsafe { (ops.assoc_tree_min)(root) };
	while cur != 0 {
		let val_slot = cur + ASSOC_VAL_OFF;
		let val = unsafe { read::<RawValue>(val_slot) };
		if target.matches(val) {
			unsafe { write::<RawValue>(val_slot, RawValue::default()) };
			*remaining_rc -= 1;
			if *remaining_rc == 0 {
				return;
			}
		}
		let key = unsafe { read::<RawValue>(cur) };
		if target.matches(key) {
			unsafe { write::<RawValue>(cur, RawValue::default()) };
			*remaining_rc -= 1;
			let mut slot = cur;
			let next = unsafe { (ops.assoc_tree_remove)(alist_ptr, &raw mut slot) };
			let head = unsafe { read::<usize>(ops.pending_destructor_queue_a) };
			unsafe {
				write::<usize>(slot + ASSOC_LEFT_OFF, head);
				write::<usize>(ops.pending_destructor_queue_a, slot);
			}
			if *remaining_rc == 0 {
				return;
			}
			cur = next;
		} else {
			cur = unsafe { (ops.assoc_tree_successor)(cur) };
		}
	}
}

/// Low list IDs hold long-lived global lists (`GLOB.turfs`, `GLOB.machines`,
/// etc.) and are much denser than high IDs. Splitting the first `LOW_LIST_CAP`
/// IDs into finer chunks and scheduling them first prevents a single worker
/// from hitting a straggler tail at the end of Wave 2 while preserving stock
/// descending apply order via `chunk_id`.
const LOW_LIST_CAP: usize = 8192;
const LOW_LIST_CHUNK_DIV: usize = 8;

#[derive(Clone, Copy)]
enum WaveWork {
	Wave1 {
		atom_b: TableSlice,
		atom_a: TableSlice,
		area: TableSlice,
		datum: TableSlice,
		image: TableSlice,
		chunk_size: usize,
		ends: [usize; 5],
	},
	Wave2 {
		list: TableSlice,
		alist: TableSlice,
		chunk_size: usize,
		low_list_len: usize,
		low_chunk_size: usize,
		low_list_chunks: usize,
		high_list_chunks: usize,
		total_chunks: usize,
	},
	Wave3 {
		turf_var_table: usize,
		turf_var_buckets: usize,
		chunk_size: usize,
		total_chunks: usize,
	},
}

impl WaveWork {
	fn wave1(tables: &ScanTables, chunk_size: usize) -> Self {
		let c0 = tables.atom_b.len().div_ceil(chunk_size);
		let c1 = c0 + tables.atom_a.len().div_ceil(chunk_size);
		let c2 = c1 + tables.area.len().div_ceil(chunk_size);
		let c3 = c2 + tables.datum.len().div_ceil(chunk_size);
		let c4 = c3 + tables.image.len().div_ceil(chunk_size);
		Self::Wave1 {
			atom_b: tables.atom_b,
			atom_a: tables.atom_a,
			area: tables.area,
			datum: tables.datum,
			image: tables.image,
			chunk_size,
			ends: [c0, c1, c2, c3, c4],
		}
	}

	fn wave2(tables: &ScanTables, chunk_size: usize) -> Self {
		let list_len = tables.list.len();
		let low_list_len = list_len.min(LOW_LIST_CAP);
		let low_chunk_size = (chunk_size / LOW_LIST_CHUNK_DIV).max(1);
		let low_list_chunks = low_list_len.div_ceil(low_chunk_size);
		let high_list_chunks = list_len.saturating_sub(low_list_len).div_ceil(chunk_size);
		let total_chunks =
			low_list_chunks + high_list_chunks + tables.alist.len().div_ceil(chunk_size);
		Self::Wave2 {
			list: tables.list,
			alist: tables.alist,
			chunk_size,
			low_list_len,
			low_chunk_size,
			low_list_chunks,
			high_list_chunks,
			total_chunks,
		}
	}

	fn wave3(tables: &ScanTables, chunk_size: usize) -> Self {
		let total_chunks = if tables.turf_var_table == 0 {
			0
		} else {
			tables.turf_var_buckets.div_ceil(chunk_size)
		};
		Self::Wave3 {
			turf_var_table: tables.turf_var_table,
			turf_var_buckets: tables.turf_var_buckets,
			chunk_size,
			total_chunks,
		}
	}

	#[inline]
	fn total_chunks(&self) -> usize {
		match *self {
			Self::Wave1 { ends, .. } => ends[4],
			Self::Wave2 { total_chunks, .. } | Self::Wave3 { total_chunks, .. } => total_chunks,
		}
	}

	/// Maps a monotonic chunk index into a descending `[lo, hi)` slice of its
	/// table so chunk 0 covers the highest IDs (stock order).
	#[inline]
	fn descending_bounds(len: usize, local_chunk: usize, chunk_size: usize) -> (usize, usize) {
		let hi = len.saturating_sub(local_chunk * chunk_size);
		let lo = hi.saturating_sub(chunk_size);
		(lo, hi)
	}

	unsafe fn run_chunk(
		&self,
		chunk_idx: usize,
		target: &ScanTarget,
		stack: &mut Vec<usize>,
		out: &mut Vec<(u32, Hit)>,
	) -> usize {
		let chunk_id = chunk_idx as u32;
		match *self {
			Self::Wave1 {
				atom_b,
				atom_a,
				area,
				datum,
				image,
				chunk_size,
				ends,
			} => {
				if chunk_idx < ends[0] {
					let range = Self::descending_bounds(atom_b.len(), chunk_idx, chunk_size);
					unsafe {
						scan_var_table_range(
							atom_b,
							range,
							(ATOM_VAR_PTR_OFF, ATOM_VAR_COUNT_OFF),
							chunk_id,
							target,
							out,
						)
					}
				} else if chunk_idx < ends[1] {
					let range =
						Self::descending_bounds(atom_a.len(), chunk_idx - ends[0], chunk_size);
					unsafe {
						scan_var_table_range(
							atom_a,
							range,
							(ATOM_VAR_PTR_OFF, ATOM_VAR_COUNT_OFF),
							chunk_id,
							target,
							out,
						)
					}
				} else if chunk_idx < ends[2] {
					let range =
						Self::descending_bounds(area.len(), chunk_idx - ends[1], chunk_size);
					unsafe {
						scan_var_table_range(
							area,
							range,
							(AREA_VAR_PTR_OFF, AREA_VAR_COUNT_OFF),
							chunk_id,
							target,
							out,
						)
					}
				} else if chunk_idx < ends[3] {
					let range =
						Self::descending_bounds(datum.len(), chunk_idx - ends[2], chunk_size);
					unsafe {
						scan_var_table_range(
							datum,
							range,
							(DATUM_VAR_PTR_OFF, DATUM_VAR_COUNT_OFF),
							chunk_id,
							target,
							out,
						)
					}
				} else {
					let range =
						Self::descending_bounds(image.len(), chunk_idx - ends[3], chunk_size);
					unsafe { scan_image_table_range(image, range, chunk_id, target, out) }
				}
			}
			Self::Wave2 {
				list,
				alist,
				chunk_size,
				low_list_len,
				low_chunk_size,
				low_list_chunks,
				high_list_chunks,
				..
			} => {
				let list_chunks = low_list_chunks + high_list_chunks;
				if chunk_idx < low_list_chunks {
					// Schedule low dense list IDs first (in ascending slice
					// order so ID 0 starts immediately), but tag them with
					// their stock descending `chunk_id` so `apply_hits` still
					// erases high-to-low.
					let lo = chunk_idx * low_chunk_size;
					let hi = (lo + low_chunk_size).min(low_list_len);
					let stock_id = (list_chunks - 1 - chunk_idx) as u32;
					unsafe { scan_list_table_range(list, (lo, hi), stock_id, target, stack, out) }
				} else if chunk_idx < list_chunks {
					let high_idx = chunk_idx - low_list_chunks;
					let high_len = list.len() - low_list_len;
					let (rel_lo, rel_hi) = Self::descending_bounds(high_len, high_idx, chunk_size);
					let range = (low_list_len + rel_lo, low_list_len + rel_hi);
					let stock_id = high_idx as u32;
					unsafe { scan_list_table_range(list, range, stock_id, target, stack, out) }
				} else {
					let range =
						Self::descending_bounds(alist.len(), chunk_idx - list_chunks, chunk_size);
					unsafe { scan_alist_table_range(alist, range, chunk_id, target, stack, out) }
				}
			}
			Self::Wave3 {
				turf_var_table,
				turf_var_buckets,
				chunk_size,
				..
			} => {
				let range = Self::descending_bounds(turf_var_buckets, chunk_idx, chunk_size);
				unsafe { scan_turf_var_range(turf_var_table, range, chunk_id, target, out) }
			}
		}
	}
}

struct WaveJob {
	work: WaveWork,
	total_chunks: usize,
	target: ScanTarget,
	early_exit_at: usize,
	next_chunk: CachePadded<AtomicUsize>,
	found_hits: CachePadded<AtomicUsize>,
	remaining_workers: CachePadded<AtomicUsize>,
}

impl WaveJob {
	unsafe fn run_worker(&self, stack: &mut Vec<usize>, out: &mut Vec<(u32, Hit)>) {
		out.clear();
		loop {
			if self.found_hits.0.load(Ordering::Relaxed) >= self.early_exit_at {
				break;
			}
			let idx = self.next_chunk.0.fetch_add(1, Ordering::Relaxed);
			if idx >= self.total_chunks {
				break;
			}
			let chunk_hits = unsafe { self.work.run_chunk(idx, &self.target, stack, out) };
			if chunk_hits > 0 {
				self.found_hits.0.fetch_add(chunk_hits, Ordering::Relaxed);
			}
		}
	}
}

struct PoolSync {
	generation: u64,
	done_generation: u64,
	/// Stack-allocated `WaveJob` on the calling thread while a wave is live.
	job: usize,
	shutdown: bool,
}

#[repr(align(64))]
struct CachePadded<T>(T);

/// Per-worker hit buffer accessed exclusively by worker `idx` during a live
/// wave and read exclusively by the game thread after `done_generation`
/// advances. Cache-line aligned so neighboring workers never false-share
/// their `Vec` headers.
#[repr(align(64))]
struct WorkerSlot(UnsafeCell<Vec<(u32, Hit)>>);

// SAFETY: non-overlapping exclusive access enforced by `PoolShared`'s
// generation handshake.
unsafe impl Sync for WorkerSlot {}

struct PoolShared {
	sync: Mutex<PoolSync>,
	wake_workers: Condvar,
	wake_main: Condvar,
	/// One slot per background worker (`0..spawned_workers`).
	worker_hits: Box<[WorkerSlot]>,
}

/// Persistent worker pool parked on a `parking_lot::Condvar` generation
/// counter. Calling thread runs as worker 0, so `threads == 1` or spawn
/// failure degrades cleanly to inline execution.
pub(crate) struct ScanPool {
	shared: Arc<PoolShared>,
	handles: Vec<JoinHandle<()>>,
	main_stack: UnsafeCell<Vec<usize>>,
	main_hits: UnsafeCell<Vec<(u32, Hit)>>,
}

// SAFETY: `ScanPool::run_wave` is only invoked sequentially from DreamDaemon's
// game thread (guarded by `on_game_thread()`).
unsafe impl Sync for ScanPool {}

impl ScanPool {
	pub(crate) fn new(total_threads: usize) -> Self {
		let bg_want = total_threads.saturating_sub(1);
		let mut handles = Vec::with_capacity(bg_want);
		let slots: Vec<WorkerSlot> = (0..bg_want)
			.map(|_| WorkerSlot(UnsafeCell::new(Vec::new())))
			.collect();
		let shared = Arc::new(PoolShared {
			sync: Mutex::new(PoolSync {
				generation: 0,
				done_generation: 0,
				job: 0,
				shutdown: false,
			}),
			wake_workers: Condvar::new(),
			wake_main: Condvar::new(),
			worker_hits: slots.into_boxed_slice(),
		});

		for worker_idx in 0..bg_want {
			let shared_clone = Arc::clone(&shared);
			let name = format!("scan-mem-{}", worker_idx + 1);
			match thread::Builder::new().name(name).spawn(move || {
				worker_loop(worker_idx, &shared_clone);
			}) {
				Ok(handle) => handles.push(handle),
				Err(_) => break,
			}
		}

		Self {
			shared,
			handles,
			main_stack: UnsafeCell::new(Vec::with_capacity(64)),
			main_hits: UnsafeCell::new(Vec::new()),
		}
	}

	pub(crate) fn total_threads(&self) -> usize {
		self.handles.len() + 1
	}

	/// Runs Wave 1 (Stages 1-5), appending collected hits into `out`.
	/// Returns `true` if the wave stopped early because `found_hits >=
	/// early_exit_at`.
	pub(crate) unsafe fn scan_wave1(
		&self,
		tables: &ScanTables,
		chunks: ChunkConfig,
		target: &ScanTarget,
		early_exit_at: usize,
		out: &mut Vec<(u32, Hit)>,
	) -> bool {
		unsafe {
			self.run_wave(
				WaveWork::wave1(tables, chunks.wave1),
				target,
				early_exit_at,
				out,
			)
		}
	}

	/// Runs Wave 2 (Stages 6-7), appending collected hits into `out`.
	pub(crate) unsafe fn scan_wave2(
		&self,
		tables: &ScanTables,
		chunks: ChunkConfig,
		target: &ScanTarget,
		early_exit_at: usize,
		out: &mut Vec<(u32, Hit)>,
	) -> bool {
		unsafe {
			self.run_wave(
				WaveWork::wave2(tables, chunks.wave2),
				target,
				early_exit_at,
				out,
			)
		}
	}

	/// Runs Wave 3 (Stage 11: `turf_var_table`), appending collected hits into
	/// `out`.
	pub(crate) unsafe fn scan_wave3(
		&self,
		tables: &ScanTables,
		chunks: ChunkConfig,
		target: &ScanTarget,
		early_exit_at: usize,
		out: &mut Vec<(u32, Hit)>,
	) -> bool {
		unsafe {
			self.run_wave(
				WaveWork::wave3(tables, chunks.wave3),
				target,
				early_exit_at,
				out,
			)
		}
	}

	unsafe fn run_wave(
		&self,
		work: WaveWork,
		target: &ScanTarget,
		early_exit_at: usize,
		out: &mut Vec<(u32, Hit)>,
	) -> bool {
		let total_chunks = work.total_chunks();
		if total_chunks == 0 {
			return false;
		}
		let bg_workers = self.handles.len();
		let job = WaveJob {
			work,
			total_chunks,
			target: *target,
			early_exit_at,
			next_chunk: CachePadded(AtomicUsize::new(0)),
			found_hits: CachePadded(AtomicUsize::new(0)),
			remaining_workers: CachePadded(AtomicUsize::new(bg_workers)),
		};

		// SAFETY: caller serializes `run_wave` on one thread.
		let main_stack = unsafe { &mut *self.main_stack.get() };
		let main_hits = unsafe { &mut *self.main_hits.get() };

		if bg_workers == 0 || total_chunks <= 1 {
			unsafe { job.run_worker(main_stack, main_hits) };
			out.extend_from_slice(main_hits);
			return job.found_hits.0.load(Ordering::Relaxed) >= early_exit_at;
		}

		let my_gen = {
			let mut guard = self.shared.sync.lock();
			guard.generation += 1;
			guard.job = (&raw const job) as usize;
			let generation = guard.generation;
			self.shared.wake_workers.notify_all();
			generation
		};

		unsafe { job.run_worker(main_stack, main_hits) };

		// Wait until every background worker has finished reading `job` and
		// writing its `worker_hits` slot before `job` drops off this stack.
		{
			let mut guard = self.shared.sync.lock();
			while guard.done_generation != my_gen {
				self.shared.wake_main.wait(&mut guard);
			}
		}

		out.extend_from_slice(main_hits);
		for idx in 0..bg_workers {
			// SAFETY: all workers finished before `done_generation == my_gen`.
			let slot = unsafe { &*self.shared.worker_hits[idx].0.get() };
			out.extend_from_slice(slot);
		}
		job.found_hits.0.load(Ordering::Relaxed) >= early_exit_at
	}
}

impl Drop for ScanPool {
	fn drop(&mut self) {
		if self.handles.is_empty() {
			return;
		}
		{
			let mut guard = self.shared.sync.lock();
			guard.shutdown = true;
			guard.generation += 1;
			self.shared.wake_workers.notify_all();
		}
		for handle in self.handles.drain(..) {
			let _ = handle.join();
		}
	}
}

fn worker_loop(worker_idx: usize, shared: &PoolShared) {
	let mut stack = Vec::with_capacity(64);
	let mut last_gen = 0u64;
	loop {
		let (my_gen, job_ptr) = {
			let mut guard = shared.sync.lock();
			while guard.generation == last_gen {
				shared.wake_workers.wait(&mut guard);
			}
			if guard.shutdown {
				return;
			}
			last_gen = guard.generation;
			(last_gen, guard.job)
		};

		if job_ptr == 0 {
			continue;
		}
		// SAFETY: `job_ptr` points to the game thread's live `WaveJob` until
		// the last worker advances `done_generation = my_gen`.
		let job = unsafe { &*(job_ptr as *const WaveJob) };
		// SAFETY: only worker `worker_idx` writes its slot while this wave is
		// active.
		let local_hits = unsafe { &mut *shared.worker_hits[worker_idx].0.get() };
		unsafe { job.run_worker(&mut stack, local_hits) };

		if job.remaining_workers.0.fetch_sub(1, Ordering::AcqRel) == 1 {
			let mut guard = shared.sync.lock();
			guard.job = 0;
			guard.done_generation = my_gen;
			shared.wake_main.notify_one();
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[repr(C)]
	#[derive(Clone, Copy, Default)]
	struct VarEntry {
		_name_id: u32,
		_pad: u32,
		val: RawValue,
	}

	#[repr(C)]
	#[derive(Clone, Copy, Default)]
	struct FakeAssocNode {
		key: RawValue,
		val: RawValue,
		left: usize,
		right: usize,
		parent: usize,
		color: u32,
	}

	#[repr(C)]
	#[derive(Clone, Copy, Default)]
	struct FakeRawList {
		vec_ptr: usize,
		assoc_root: usize,
		_cap: u32,
		vec_len: u32,
	}

	#[repr(C)]
	#[derive(Clone, Copy, Default)]
	struct FakeTurfVarNode {
		_cell_id: u32,
		next: usize,
		var_ptr: usize,
		var_count: u16,
		_pad: u16,
	}

	#[repr(C)]
	#[derive(Clone, Copy, Default)]
	struct FakeMoveCache {
		_pad: [u32; 3],
		head: usize,
	}

	#[repr(C)]
	#[derive(Clone, Copy, Default)]
	struct FakeMoveCacheNode {
		_pad0: [u32; 3],
		next: usize,
		_pad1: [u32; 3],
		val: RawValue,
	}

	const TEST_TAG_DATUM: u8 = 0x21;
	const TEST_TAG_DATUM_VARS_PROXY: u8 = 0x2C;

	fn test_tag_class() -> [u8; 256] {
		let mut table = [0u8; 256];
		for (i, slot) in table.iter_mut().enumerate() {
			*slot = i as u8;
		}
		table[TEST_TAG_DATUM_VARS_PROXY as usize] = TEST_TAG_DATUM;
		table
	}

	fn make_val(tag: u8, data: u32) -> RawValue {
		RawValue {
			tag_word: u32::from(tag),
			data,
		}
	}

	fn cmp_raw_value(a: RawValue, b: RawValue) -> std::cmp::Ordering {
		a.tag().cmp(&b.tag()).then_with(|| a.data.cmp(&b.data))
	}

	unsafe extern "C" fn fake_assoc_min(mut root: usize) -> usize {
		if root == 0 {
			return 0;
		}
		loop {
			let left = unsafe { (*(root as *const FakeAssocNode)).left };
			if left == 0 {
				return root;
			}
			root = left;
		}
	}

	unsafe extern "C" fn fake_assoc_successor(mut node: usize) -> usize {
		if node == 0 {
			return 0;
		}
		let right = unsafe { (*(node as *const FakeAssocNode)).right };
		if right != 0 {
			return unsafe { fake_assoc_min(right) };
		}
		let mut parent = unsafe { (*(node as *const FakeAssocNode)).parent };
		while parent != 0 && unsafe { (*(parent as *const FakeAssocNode)).right } == node {
			node = parent;
			parent = unsafe { (*(parent as *const FakeAssocNode)).parent };
		}
		parent
	}

	unsafe extern "C" fn fake_assoc_find(mut root: usize, tag_word: u32, data: u32) -> usize {
		let needle = RawValue { tag_word, data };
		while root != 0 {
			let n = unsafe { &*(root as *const FakeAssocNode) };
			match cmp_raw_value(needle, n.key) {
				std::cmp::Ordering::Equal => return root,
				std::cmp::Ordering::Less => root = n.left,
				std::cmp::Ordering::Greater => root = n.right,
			}
		}
		0
	}

	/// Standard BST delete mirroring BYOND's `assoc_tree_detach` (including
	/// 2-child `(key, val)` swap with the in-order successor).
	unsafe extern "C" fn fake_assoc_detach(root_slot: usize, mut node: usize) -> usize {
		if node == 0 {
			return 0;
		}
		let root_ptr = root_slot as *mut usize;
		let n = unsafe { &mut *(node as *mut FakeAssocNode) };
		if n.left != 0 && n.right != 0 {
			let succ = unsafe { fake_assoc_min(n.right) };
			let s = unsafe { &mut *(succ as *mut FakeAssocNode) };
			std::mem::swap(&mut n.key, &mut s.key);
			std::mem::swap(&mut n.val, &mut s.val);
			node = succ;
		}
		let d = unsafe { &mut *(node as *mut FakeAssocNode) };
		let child = if d.left != 0 { d.left } else { d.right };
		let parent = d.parent;
		if child != 0 {
			unsafe { (*(child as *mut FakeAssocNode)).parent = parent };
		}
		if parent == 0 {
			unsafe { *root_ptr = child };
		} else {
			let p = unsafe { &mut *(parent as *mut FakeAssocNode) };
			if p.left == node {
				p.left = child;
			} else {
				p.right = child;
			}
		}
		d.left = 0;
		d.right = 0;
		d.parent = 0;
		node
	}

	/// Mirrors BYOND's `assoc_tree_remove`: detaches `*node_slot` (possibly
	/// swapping with its successor and updating `*node_slot` to the detached
	/// node) and returns the next in-order node.
	unsafe extern "C" fn fake_assoc_remove(root_slot: usize, node_slot: *mut usize) -> usize {
		let orig = unsafe { *node_slot };
		if orig == 0 {
			return 0;
		}
		let had_both = unsafe {
			let n = &*(orig as *const FakeAssocNode);
			n.left != 0 && n.right != 0
		};
		let next_if_not_swapped = unsafe { fake_assoc_successor(orig) };
		let detached = unsafe { fake_assoc_detach(root_slot, orig) };
		unsafe { *node_slot = detached };
		// When `orig` had two children, `fake_assoc_detach` moved the
		// successor's `(key, val)` into `orig` itself, so `orig` now holds the
		// next in-order entry.
		if had_both { orig } else { next_if_not_swapped }
	}

	fn bst_insert(root: &mut usize, node: *mut FakeAssocNode) {
		let node_addr = node as usize;
		if *root == 0 {
			*root = node_addr;
			return;
		}
		let key = unsafe { (*node).key };
		let mut cur = *root;
		loop {
			let c = unsafe { &mut *(cur as *mut FakeAssocNode) };
			if cmp_raw_value(key, c.key) == std::cmp::Ordering::Less {
				if c.left == 0 {
					c.left = node_addr;
					unsafe { (*node).parent = cur };
					return;
				}
				cur = c.left;
			} else {
				if c.right == 0 {
					c.right = node_addr;
					unsafe { (*node).parent = cur };
					return;
				}
				cur = c.right;
			}
		}
	}

	fn fake_ops(queue_a: &mut usize) -> ApplyOps {
		ApplyOps {
			assoc_tree_find: fake_assoc_find,
			assoc_tree_detach: fake_assoc_detach,
			assoc_tree_remove: fake_assoc_remove,
			assoc_tree_min: fake_assoc_min,
			assoc_tree_successor: fake_assoc_successor,
			pending_destructor_queue_a: (queue_a as *mut usize) as usize,
		}
	}

	fn collect_queue(mut head: usize) -> Vec<usize> {
		let mut out = Vec::new();
		while head != 0 {
			out.push(head);
			head = unsafe { (*(head as *const FakeAssocNode)).left };
		}
		out
	}

	fn run_full_scan_and_apply(
		pool: &ScanPool,
		chunks: ChunkConfig,
		tables: &ScanTables,
		queue_a: &mut usize,
		queue_b: usize,
		remaining_rc: &mut u32,
		target: &ScanTarget,
	) -> (usize, bool) {
		let ops = fake_ops(queue_a);
		let mut hits = Vec::new();
		let mut waves_run = 0usize;

		waves_run += 1;
		let early1 =
			unsafe { pool.scan_wave1(tables, chunks, target, *remaining_rc as usize, &mut hits) };
		unsafe { apply_hits(&ops, &mut hits, remaining_rc, target) };
		if *remaining_rc == 0 {
			return (waves_run, true);
		}

		hits.clear();
		waves_run += 1;
		let early2 =
			unsafe { pool.scan_wave2(tables, chunks, target, *remaining_rc as usize, &mut hits) };
		unsafe { apply_hits(&ops, &mut hits, remaining_rc, target) };
		if *remaining_rc == 0 {
			return (waves_run, true);
		}

		hits.clear();
		let live_qa = *queue_a;
		unsafe {
			scan_inline_stages(tables, live_qa, queue_b, target, &mut hits);
			apply_hits(&ops, &mut hits, remaining_rc, target);
		}
		if *remaining_rc == 0 {
			return (waves_run, true);
		}

		hits.clear();
		waves_run += 1;
		let early3 =
			unsafe { pool.scan_wave3(tables, chunks, target, *remaining_rc as usize, &mut hits) };
		unsafe { apply_hits(&ops, &mut hits, remaining_rc, target) };
		(waves_run, early1 || early2 || early3 || *remaining_rc == 0)
	}

	#[test]
	fn covers_all_eleven_stages_proxy_tags_and_thread_parity() {
		let tag_class = test_tag_class();
		let target_data = 0x1234u32;

		for threads in [1usize, 4] {
			let pool = ScanPool::new(threads);
			let chunks = ChunkConfig {
				wave1: 2,
				wave2: 2,
				wave3: 2,
			};

			// Stages 1-4: atom_b, atom_a, area, datum VarBlocks (including a
			// proxy tag match on datum).
			let mut mob_vars = [
				VarEntry {
					val: make_val(TEST_TAG_DATUM, target_data),
					..Default::default()
				},
				VarEntry {
					val: make_val(TEST_TAG_DATUM, 99),
					..Default::default()
				},
			];
			let mut mob_buf = [0u8; 0x40];
			unsafe {
				write(
					mob_buf.as_mut_ptr() as usize + ATOM_VAR_PTR_OFF,
					mob_vars.as_mut_ptr() as usize,
				);
				write(
					mob_buf.as_mut_ptr() as usize + ATOM_VAR_COUNT_OFF,
					mob_vars.len() as u16,
				);
			}
			let mob_ptrs = [0usize, mob_buf.as_mut_ptr() as usize, 0usize];

			let mut obj_vars = [VarEntry {
				val: make_val(TEST_TAG_DATUM, target_data),
				..Default::default()
			}];
			let mut obj_buf = [0u8; 0x40];
			unsafe {
				write(
					obj_buf.as_mut_ptr() as usize + ATOM_VAR_PTR_OFF,
					obj_vars.as_mut_ptr() as usize,
				);
				write(
					obj_buf.as_mut_ptr() as usize + ATOM_VAR_COUNT_OFF,
					obj_vars.len() as u16,
				);
			}
			let obj_ptrs = [obj_buf.as_mut_ptr() as usize];

			let mut area_vars = [VarEntry {
				val: make_val(TEST_TAG_DATUM, target_data),
				..Default::default()
			}];
			let mut area_buf = [0u8; 0x38];
			unsafe {
				write(
					area_buf.as_mut_ptr() as usize + AREA_VAR_PTR_OFF,
					area_vars.as_mut_ptr() as usize,
				);
				write(
					area_buf.as_mut_ptr() as usize + AREA_VAR_COUNT_OFF,
					area_vars.len() as u16,
				);
			}
			let area_ptrs = [area_buf.as_mut_ptr() as usize];

			let mut datum_vars = [VarEntry {
				val: make_val(TEST_TAG_DATUM_VARS_PROXY, target_data),
				..Default::default()
			}];
			let mut datum_buf = [0u8; 0x10];
			unsafe {
				write(
					datum_buf.as_mut_ptr() as usize + DATUM_VAR_PTR_OFF,
					datum_vars.as_mut_ptr() as usize,
				);
				write(
					datum_buf.as_mut_ptr() as usize + DATUM_VAR_COUNT_OFF,
					datum_vars.len() as u16,
				);
			}
			let datum_ptrs = [datum_buf.as_mut_ptr() as usize];

			// Stage 5: image VarBlock + active/inactive `image+52`.
			let mut img_vars = [VarEntry {
				val: make_val(TEST_TAG_DATUM, target_data),
				..Default::default()
			}];
			let mut extra_active = [0u8; 0x110];
			extra_active[IMAGE_EXTRA_ACTIVE_OFF] = 1;
			unsafe {
				write(
					extra_active.as_mut_ptr() as usize + 0x7C,
					make_val(TEST_TAG_DATUM, target_data),
				);
			}
			let mut img_active = [0u8; 0x40];
			unsafe {
				write(
					img_active.as_mut_ptr() as usize + IMAGE_VAR_PTR_OFF,
					img_vars.as_mut_ptr() as usize,
				);
				write(
					img_active.as_mut_ptr() as usize + IMAGE_VAR_COUNT_OFF,
					img_vars.len() as u16,
				);
				write(
					img_active.as_mut_ptr() as usize + IMAGE_EXTRA_PTR_OFF,
					extra_active.as_mut_ptr() as usize,
				);
			}
			let mut extra_inactive = [0u8; 0x110];
			extra_inactive[IMAGE_EXTRA_ACTIVE_OFF] = 0;
			unsafe {
				write(
					extra_inactive.as_mut_ptr() as usize + 0x74,
					make_val(TEST_TAG_DATUM, target_data),
				);
			}
			let mut img_inactive = [0u8; 0x40];
			unsafe {
				write(
					img_inactive.as_mut_ptr() as usize + IMAGE_EXTRA_PTR_OFF,
					extra_inactive.as_mut_ptr() as usize,
				);
			}
			let img_ptrs = [
				img_active.as_mut_ptr() as usize,
				img_inactive.as_mut_ptr() as usize,
			];

			// Stage 6: list with duplicate vector entries sharing one assoc
			// key, a distinct proxy-tag assoc key, and a matching assoc value.
			let mut list_vec = [
				make_val(TEST_TAG_DATUM, target_data),
				make_val(TEST_TAG_DATUM, target_data),
				make_val(TEST_TAG_DATUM_VARS_PROXY, target_data),
				make_val(TEST_TAG_DATUM, 777),
			];
			let mut assoc_nodes = [
				FakeAssocNode {
					key: make_val(TEST_TAG_DATUM, target_data),
					val: make_val(0x2A, 1),
					..Default::default()
				},
				FakeAssocNode {
					key: make_val(TEST_TAG_DATUM, 777),
					val: make_val(TEST_TAG_DATUM, target_data),
					..Default::default()
				},
				FakeAssocNode {
					key: make_val(TEST_TAG_DATUM_VARS_PROXY, target_data),
					val: make_val(0x2A, 2),
					..Default::default()
				},
			];
			let mut list_assoc_root = 0usize;
			for node in &mut assoc_nodes {
				bst_insert(&mut list_assoc_root, node);
			}
			let mut raw_list = FakeRawList {
				vec_ptr: list_vec.as_mut_ptr() as usize,
				assoc_root: list_assoc_root,
				_cap: list_vec.len() as u32,
				vec_len: list_vec.len() as u32,
			};
			let list_ptrs = [(&raw mut raw_list) as usize];

			// Stage 7: alist with a node whose key AND val both match, plus a
			// val-only node, plus a non-matching node.
			let mut alist_nodes = [
				FakeAssocNode {
					key: make_val(TEST_TAG_DATUM, target_data),
					val: make_val(TEST_TAG_DATUM, target_data),
					..Default::default()
				},
				FakeAssocNode {
					key: make_val(0x2A, 10),
					val: make_val(TEST_TAG_DATUM, target_data),
					..Default::default()
				},
				FakeAssocNode {
					key: make_val(0x2A, 20),
					val: make_val(0x2A, 30),
					..Default::default()
				},
			];
			let mut alist_root = 0usize;
			for node in &mut alist_nodes {
				bst_insert(&mut alist_root, node);
			}
			let alist_ptrs = [(&raw mut alist_root) as usize];

			// Stage 8: pre-existing pending_destructor_queue_a and _b.
			let mut pre_qa_node = FakeAssocNode {
				key: RawValue::default(),
				val: make_val(TEST_TAG_DATUM, target_data),
				..Default::default()
			};
			let mut queue_a = (&raw mut pre_qa_node) as usize;
			let mut pre_qb_node = FakeAssocNode {
				key: make_val(TEST_TAG_DATUM, target_data),
				val: make_val(TEST_TAG_DATUM, target_data),
				..Default::default()
			};
			let queue_b = (&raw mut pre_qb_node) as usize;

			// Stage 9: move_cache_table.
			let mut mc_node = FakeMoveCacheNode {
				val: make_val(TEST_TAG_DATUM, target_data),
				..Default::default()
			};
			let mut mc_entry = FakeMoveCache {
				head: (&raw mut mc_node) as usize,
				..Default::default()
			};
			let mc_ptrs = [(&raw mut mc_entry) as usize];

			// Stage 10: filter_handle_table.
			let mut filter_entry = make_val(TEST_TAG_DATUM, target_data);
			let filter_ptrs = [(&raw mut filter_entry) as usize];

			// Stage 11: turf_var_table.
			let mut turf_vars = [VarEntry {
				val: make_val(TEST_TAG_DATUM, target_data),
				..Default::default()
			}];
			let mut turf_node = FakeTurfVarNode {
				_cell_id: 1,
				next: 0,
				var_ptr: turf_vars.as_mut_ptr() as usize,
				var_count: 1,
				_pad: 0,
			};
			let turf_buckets = [0usize, (&raw mut turf_node) as usize, 0usize, 0usize];

			let tables = ScanTables {
				atom_b: TableSlice {
					ptr: mob_ptrs.as_ptr() as usize,
					count: mob_ptrs.len(),
				},
				atom_a: TableSlice {
					ptr: obj_ptrs.as_ptr() as usize,
					count: obj_ptrs.len(),
				},
				area: TableSlice {
					ptr: area_ptrs.as_ptr() as usize,
					count: area_ptrs.len(),
				},
				datum: TableSlice {
					ptr: datum_ptrs.as_ptr() as usize,
					count: datum_ptrs.len(),
				},
				image: TableSlice {
					ptr: img_ptrs.as_ptr() as usize,
					count: img_ptrs.len(),
				},
				list: TableSlice {
					ptr: list_ptrs.as_ptr() as usize,
					count: list_ptrs.len(),
				},
				alist: TableSlice {
					ptr: alist_ptrs.as_ptr() as usize,
					count: alist_ptrs.len(),
				},
				move_cache: TableSlice {
					ptr: mc_ptrs.as_ptr() as usize,
					count: mc_ptrs.len(),
				},
				filter_handle: TableSlice {
					ptr: filter_ptrs.as_ptr() as usize,
					count: filter_ptrs.len(),
				},
				turf_var_table: turf_buckets.as_ptr() as usize,
				turf_var_buckets: turf_buckets.len(),
			};

			// Total real matches:
			// mob(1) + obj(1) + area(1) + datum(1) + img_var(1) +
			// img_extra_active(1)
			// + list_assoc_val(1) + list_vec(3) + alist(3: 1 key + 2 vals)
			// + qa(1) + qb(2) + move_cache(1) + filter(1) + turf_var(1) = 19.
			// Add 2 leaked refs to force a full scan across all 3 waves.
			let target = ScanTarget {
				tag: TEST_TAG_DATUM,
				data: target_data,
				tag_class,
			};
			let mut remaining_rc = 21u32;
			let (waves, _) = run_full_scan_and_apply(
				&pool,
				chunks,
				&tables,
				&mut queue_a,
				queue_b,
				&mut remaining_rc,
				&target,
			);
			assert_eq!(waves, 3, "threads={threads}");
			assert_eq!(
				remaining_rc, 2,
				"threads={threads}: expected 19 matches leaving 2 leaked"
			);

			// Inactive `image+52` must stay untouched; active one must be
			// zeroed.
			assert!(unsafe { read::<RawValue>(extra_active.as_ptr() as usize + 0x7C) }.is_zero());
			assert_eq!(
				unsafe { read::<RawValue>(extra_inactive.as_ptr() as usize + 0x74) },
				make_val(TEST_TAG_DATUM, target_data)
			);
			assert!(mob_vars[0].val.is_zero());
			assert_eq!(mob_vars[1].val, make_val(TEST_TAG_DATUM, 99));
			assert!(obj_vars[0].val.is_zero());
			assert!(area_vars[0].val.is_zero());
			assert!(datum_vars[0].val.is_zero());
			assert!(img_vars[0].val.is_zero());
			assert!(list_vec[0].is_zero());
			assert!(list_vec[1].is_zero());
			assert!(list_vec[2].is_zero());
			assert_eq!(list_vec[3], make_val(TEST_TAG_DATUM, 777));
			assert!(pre_qa_node.val.is_zero());
			assert!(pre_qb_node.key.is_zero());
			assert!(pre_qb_node.val.is_zero());
			assert!(mc_node.val.is_zero());
			assert!(filter_entry.is_zero());
			assert!(turf_vars[0].val.is_zero());

			// Two list assoc keys + one alist key pushed ahead of pre_qa_node.
			let queued = collect_queue(queue_a);
			assert_eq!(queued.len(), 4, "threads={threads}");
			assert_eq!(*queued.last().unwrap(), (&raw mut pre_qa_node) as usize);
			for &addr in &queued[..3] {
				assert!(unsafe { (*(addr as *const FakeAssocNode)).key }.is_zero());
			}
			// Surviving list assoc node is only key=777 with zeroed val.
			let surviving_list_node = unsafe { &*(raw_list.assoc_root as *const FakeAssocNode) };
			assert_eq!(surviving_list_node.key, make_val(TEST_TAG_DATUM, 777));
			assert!(surviving_list_node.val.is_zero());
			// Surviving alist nodes are key=10 (zeroed val) and key=20
			// (val=30).
			let mut cur = unsafe { fake_assoc_min(alist_root) };
			let mut rem_alist = Vec::new();
			while cur != 0 {
				let n = unsafe { &*(cur as *const FakeAssocNode) };
				rem_alist.push((n.key, n.val));
				cur = unsafe { fake_assoc_successor(cur) };
			}
			assert_eq!(rem_alist, vec![
				(make_val(0x2A, 10), RawValue::default()),
				(make_val(0x2A, 20), make_val(0x2A, 30)),
			]);
		}
	}

	#[test]
	fn early_exit_skips_wave2_and_wave3_and_prevents_undercount_underflow() {
		let tag_class = test_tag_class();
		let target_data = 42u32;
		let pool = ScanPool::new(2);
		let chunks = ChunkConfig {
			wave1: 1,
			wave2: 1,
			wave3: 1,
		};

		let mut datum_vars = [
			VarEntry {
				val: make_val(TEST_TAG_DATUM, target_data),
				..Default::default()
			},
			VarEntry {
				val: make_val(TEST_TAG_DATUM, target_data),
				..Default::default()
			},
		];
		let mut datum_buf = [0u8; 0x10];
		unsafe {
			write(
				datum_buf.as_mut_ptr() as usize + DATUM_VAR_PTR_OFF,
				datum_vars.as_mut_ptr() as usize,
			);
			write(
				datum_buf.as_mut_ptr() as usize + DATUM_VAR_COUNT_OFF,
				datum_vars.len() as u16,
			);
		}
		let datum_ptrs = [datum_buf.as_mut_ptr() as usize];

		let mut list_vec = [make_val(TEST_TAG_DATUM, target_data)];
		let mut raw_list = FakeRawList {
			vec_ptr: list_vec.as_mut_ptr() as usize,
			assoc_root: 0,
			_cap: 1,
			vec_len: 1,
		};
		let list_ptrs = [(&raw mut raw_list) as usize];

		let tables = ScanTables {
			datum: TableSlice {
				ptr: datum_ptrs.as_ptr() as usize,
				count: 1,
			},
			list: TableSlice {
				ptr: list_ptrs.as_ptr() as usize,
				count: 1,
			},
			..Default::default()
		};

		// Refcount undercount: 1 expected, 3 exist (2 in datum, 1 in list).
		// Must stop in Wave 1 at rc == 0 without underflowing or touching list.
		let target = ScanTarget {
			tag: TEST_TAG_DATUM,
			data: target_data,
			tag_class,
		};
		let mut queue_a = 0usize;
		let mut remaining_rc = 1u32;
		let (waves, early) = run_full_scan_and_apply(
			&pool,
			chunks,
			&tables,
			&mut queue_a,
			0,
			&mut remaining_rc,
			&target,
		);
		assert_eq!(waves, 1);
		assert!(early);
		assert_eq!(remaining_rc, 0);
		// Descending inside VarBlock zeroes index 1 first, leaving index 0 and
		// list_vec[0] untouched.
		assert!(datum_vars[1].val.is_zero());
		assert_eq!(datum_vars[0].val, make_val(TEST_TAG_DATUM, target_data));
		assert_eq!(list_vec[0], make_val(TEST_TAG_DATUM, target_data));
	}

	#[test]
	fn image_extra_list_ids_decrement_without_writing_and_ignore_no_id() {
		let tag_class = test_tag_class();
		let pool = ScanPool::new(1);
		let mut extra = [0u8; 0x110];
		extra[IMAGE_EXTRA_ACTIVE_OFF] = 1;
		unsafe {
			write(extra.as_mut_ptr() as usize + 0xF0, 77u32);
			write(extra.as_mut_ptr() as usize + 0xEC, NO_ID);
			write(extra.as_mut_ptr() as usize + 0xF4, 77u32);
			write(extra.as_mut_ptr() as usize + 0xF8, NO_ID);
			write(extra.as_mut_ptr() as usize + 0xFC, 88u32);
		}
		let mut img = [0u8; 0x40];
		unsafe {
			write(
				img.as_mut_ptr() as usize + IMAGE_EXTRA_PTR_OFF,
				extra.as_mut_ptr() as usize,
			);
		}
		let img_ptrs = [img.as_mut_ptr() as usize];
		let tables = ScanTables {
			image: TableSlice {
				ptr: img_ptrs.as_ptr() as usize,
				count: 1,
			},
			..Default::default()
		};

		// Deleting list 77 decrements twice without modifying `extra`.
		let mut queue_a = 0usize;
		let mut rc = 3u32;
		let target_77 = ScanTarget {
			tag: TAG_LIST,
			data: 77,
			tag_class,
		};
		run_full_scan_and_apply(
			&pool,
			ChunkConfig::PRODUCTION,
			&tables,
			&mut queue_a,
			0,
			&mut rc,
			&target_77,
		);
		assert_eq!(rc, 1);
		assert_eq!(unsafe { read::<u32>(extra.as_ptr() as usize + 0xF0) }, 77);
		assert_eq!(unsafe { read::<u32>(extra.as_ptr() as usize + 0xF4) }, 77);

		// Target `NO_ID` (`0xFFFF`) must never match empty `NO_ID` slots.
		let mut rc_no_id = 5u32;
		let target_no_id = ScanTarget {
			tag: TAG_LIST,
			data: NO_ID,
			tag_class,
		};
		run_full_scan_and_apply(
			&pool,
			ChunkConfig::PRODUCTION,
			&tables,
			&mut queue_a,
			0,
			&mut rc_no_id,
			&target_no_id,
		);
		assert_eq!(rc_no_id, 5);
	}
}
