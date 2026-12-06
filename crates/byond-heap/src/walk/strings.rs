//! The string table pass - not a `HeapVisitor` walk, because there are no
//! `Value`s here, just interned `char*` buffers.
//!
//! `get_string_table_entry` (BYOND's own accessor) never returns null for a
//! dead slot - it lazily interns an empty string instead, which is why BYOND's
//! own report charges 32 B per dead slot. Reading
//! `strings_table[id]` directly, as this pass does, sees the real answer: a
//! dead slot's raw pointer is null, and the true byte cost of a table entry
//! nothing points at is 0. This pass charges 0, deliberately disagreeing with
//! BYOND's own count.

use crate::{globals, walk::MIN_PLAUSIBLE_PTR};

/// Hard cap on a single string's length, in case a corrupt `char*` is missing
/// its NUL terminator - bounds the scan rather than trusting `strlen`.
const MAX_SANE_STRING_LEN: usize = 1 << 20;

/// Totals from one pass over the string table.
#[derive(Debug, Default, Clone, Copy)]
pub struct StringTableStats {
	/// Table capacity - `strings_len()`, not the live count.
	pub slots: usize,
	/// Slots with a non-null entry and a non-null `char*`.
	pub live: usize,
	/// Sum of `strlen(s) + 1` (the NUL) over every live string. BYOND's own
	/// report charges `strlen` with no terminator - see the module doc.
	pub char_bytes: u64,
}

/// Walk the string table and total its live entries.
///
/// # Safety
///
/// Same contract as the rest of [`crate::walk`]: [`crate::symbols::init`] must
/// have succeeded, and BYOND must not be concurrently reallocating the table -
/// call this from a BYOND thread with DM stopped.
pub unsafe fn string_table_stats() -> StringTableStats {
	let mut stats = StringTableStats::default();
	if !globals::strings_available() {
		return stats;
	}
	let table = *globals::strings_table();
	if table.is_null() {
		return stats;
	}
	let len = *globals::strings_len() as usize;
	stats.slots = len;

	for id in 0..len {
		let entry = *table.add(id);
		if entry.is_null() {
			continue;
		}
		// StringEntry+0 is the char* value; see resolve::resolve_string.
		let str_ptr = *(entry as *const *const u8);
		if str_ptr.is_null() {
			continue;
		}
		// Same backstop as walk_varblock's: a mis-resolved table would hand
		// back small integers rather than real pointers.
		if (str_ptr as usize) < MIN_PLAUSIBLE_PTR {
			continue;
		}
		stats.live += 1;
		stats.char_bytes += bounded_strlen(str_ptr) as u64 + 1;
	}
	stats
}

/// `strlen`, but stopping at [`MAX_SANE_STRING_LEN`] rather than trusting a
/// NUL exists - a corrupt `char*` must not walk off the end of the heap.
unsafe fn bounded_strlen(ptr: *const u8) -> usize {
	let mut len = 0usize;
	while len < MAX_SANE_STRING_LEN && *ptr.add(len) != 0 {
		len += 1;
	}
	len
}
