//! A growable array that never asks the allocator for a big contiguous block.
//!
//! # The problem this exists for
//!
//! `Vec` growth reallocates and copies. That is fine in a 64-bit process and
//! fatal in a 32-bit DreamDaemon, where the *contiguous* request is what fails
//! first: a process with 900 MB free can still refuse a 96 MB one because no
//! single hole is that big. Worse, the copy means the peak is roughly double
//! the data - the old buffer and the new one are both live across the `memcpy`.
//!
//! Reserving in fixed steps rather than doubling does **not** fix this, which
//! is the thing the previous round of work got wrong. `Vec::try_reserve_exact`
//! on a full `Vec` still allocates a new buffer and copies the old one over, so
//! a 4 MB step near the top of a 50 MB budget still holds ~104 MB for the
//! duration of the copy. Chunked reservation turned the peak from `3n` into `2n
//! + chunk`; it did not remove it.
//!
//! `Paged<T>` removes it. Elements live in fixed-size pages of about a megabyte
//! each, indexed by shift and mask. Growing allocates one more page and copies
//! nothing, so the largest single request is one page no matter how big the
//! array gets, and the peak is the data plus one page.
//!
//! # Why this is not a crate
//!
//! Checked 2026-08-12, and nothing fits:
//!
//! - `boxcar` is chunked and indexable, but it is a *concurrent* vector - every
//!   slot carries its own initialization atomic, its bucket array is stored
//!   inline so the handle itself is large, and it has no fallible API at all
//!   (`push` and `reserve` abort on allocation failure).
//! - `stable-vec` keeps its elements in one contiguous buffer; stable *indices*
//!   are not the property needed here.
//! - `fallible_collections` gives `Vec` the `try_*` methods, which is the half
//!   of the problem std already solved - it stays contiguous, so the copy is
//!   still there.
//! - `typed-arena` / `bumpalo` allocate in chunks but hand back references
//!   rather than indices, and neither is fallible.
//!
//! # Do not swap this back to a `Vec`
//!
//! `Vec<OwnerEdge>` compiles cleanly in place of this, passes every test, and
//! reintroduces a ~50 MB contiguous allocation with a ~100 MB transient on the
//! exact code path that already killed a live server once (see the README's
//! incident note). The `memory_budget` test's largest-single-allocation
//! assertion is what would catch it.

use crate::dense;

/// How big a page should be, before rounding the element count down to a power
/// of two.
///
/// A megabyte is a compromise: small enough that a fragmented 32-bit heap
/// almost always has a hole for one, large enough that the per-page `Vec`
/// header and the page-index spine stay negligible (about 80 pages, 12 bytes
/// each, for a 50 MB edge list).
const TARGET_PAGE_BYTES: usize = 1 << 20;

/// Elements per page: the largest power of two that fits in
/// [`TARGET_PAGE_BYTES`].
///
/// A power of two so that indexing is a shift and a mask rather than a divide.
/// `OwnerEdge` at 20 bytes gives 32,768 elements (640 KB); a 16-byte record
/// gives 65,536 (a full megabyte).
const fn page_len<T>() -> usize {
	let elem = size_of::<T>();
	let mut n = 1;
	while n * 2 * elem <= TARGET_PAGE_BYTES {
		n *= 2;
	}
	n
}

/// A `Vec`-like append-only array stored as fixed-size pages.
///
/// Every page except the last is exactly [`page_len`] elements, which is what
/// makes the shift-and-mask indexing correct. That invariant holds because
/// [`Paged::try_push`] only starts a new page once the current one is full, and
/// nothing here ever removes an element.
#[derive(Debug)]
pub struct Paged<T> {
	pages: Vec<Vec<T>>,
	len: usize,
}

// `derive(Default)` would demand `T: Default`, which `OwnerEdge` has no reason
// to be.
impl<T> Default for Paged<T> {
	fn default() -> Self {
		Self::new()
	}
}

impl<T> Paged<T> {
	/// An empty one, in a const context. Lets a caller keep a `static` empty
	/// array to borrow from - see `owners::NO_EDGES`.
	#[must_use]
	pub const fn new() -> Self {
		Self {
			pages: Vec::new(),
			len: 0,
		}
	}

	/// Elements per page, for callers that want to size a budget in whole
	/// pages.
	#[must_use]
	pub const fn page_len() -> usize {
		page_len::<T>()
	}

	#[must_use]
	pub fn len(&self) -> usize {
		self.len
	}

	#[must_use]
	pub fn is_empty(&self) -> bool {
		self.len == 0
	}

	/// The element at `index`, or `None` past the end.
	#[must_use]
	pub fn get(&self, index: usize) -> Option<&T> {
		if index >= self.len {
			return None;
		}
		// Exact because every page but the last is full - see the type's doc.
		let page = index >> page_len::<T>().trailing_zeros();
		Some(&self.pages[page][index & (page_len::<T>() - 1)])
	}

	/// The element at `index`, mutably, or `None` past the end.
	#[must_use]
	pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
		if index >= self.len {
			return None;
		}
		let page = index >> page_len::<T>().trailing_zeros();
		Some(&mut self.pages[page][index & (page_len::<T>() - 1)])
	}

	/// `len` clones of `value`, allocated one page at a time.
	///
	/// The counterpart to [`Paged::try_push`] for an array whose slots are
	/// written *by index* rather than appended: an inventory keyed by an id
	/// that arrives in whatever order the heap hands it over cannot be built
	/// by pushing. Every page exists from the start, so [`Paged::get_mut`] can
	/// reach any slot.
	///
	/// Still one page per allocation. The whole array can be tens of megabytes
	/// and no single request is over [`TARGET_PAGE_BYTES`], which is the entire
	/// point on a fragmented 32-bit heap.
	pub fn try_filled(len: usize, value: T) -> Result<Self, String>
	where
		T: Clone,
	{
		let mut out = Self::new();
		let page_count = len.div_ceil(page_len::<T>());
		out.pages.try_reserve_exact(page_count).map_err(|_| {
			format!("out of memory: the page index could not hold {page_count} pages")
		})?;
		let mut left = len;
		while left > 0 {
			let fill = left.min(page_len::<T>());
			let mut page = Vec::new();
			// Reserved to a whole page even when the tail is short, so "every
			// page has capacity `page_len`" stays true and a later
			// `try_push` onto a filled array cannot reallocate one.
			dense::try_reserve_into(&mut page, page_len::<T>())?;
			page.resize(fill, value.clone());
			out.pages.push(page);
			left -= fill;
		}
		out.len = len;
		Ok(out)
	}

	/// Append one element, or say why it did not fit.
	///
	/// The only allocation this can make is one whole page, and only once every
	/// [`page_len`] calls. Nothing is ever copied.
	pub fn try_push(&mut self, value: T) -> Result<(), String> {
		if self.pages.last().is_none_or(|p| p.len() == page_len::<T>()) {
			let mut page = Vec::new();
			dense::try_reserve_into(&mut page, page_len::<T>())?;
			// The spine holds one 12-byte `Vec` header per megabyte of data, so
			// letting it double is fine - but it is still an allocation, and
			// this type's whole promise is that it has no path to
			// `handle_alloc_error`.
			self.pages.try_reserve(1).map_err(|_| {
				format!(
					"out of memory: the page index could not grow past {} pages",
					self.pages.len()
				)
			})?;
			self.pages.push(page);
		}
		// Cannot reallocate: the page was reserved to exactly `page_len` and a
		// new one is started the moment it fills, so this `push` always has
		// room.
		self.pages
			.last_mut()
			.expect("a page was just ensured")
			.push(value);
		self.len += 1;
		Ok(())
	}

	/// Every element in insertion order.
	pub fn iter(&self) -> impl Iterator<Item = &T> {
		self.pages.iter().flat_map(|page| page.iter())
	}

	/// Collect an iterator into a `Paged`, or say why it did not fit.
	pub fn try_from_iter(items: impl IntoIterator<Item = T>) -> Result<Self, String> {
		let mut out = Self::default();
		for item in items {
			out.try_push(item)?;
		}
		Ok(out)
	}
}

impl<'a, T> IntoIterator for &'a Paged<T> {
	type IntoIter = std::iter::Flatten<std::slice::Iter<'a, Vec<T>>>;
	type Item = &'a T;

	fn into_iter(self) -> Self::IntoIter {
		self.pages.iter().flatten()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Same width as `OwnerEdge`, which is what this type actually holds - so
	/// the page arithmetic under test is the arithmetic that ships.
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	struct Twenty([u32; 5]);

	fn twenty(n: u32) -> Twenty {
		Twenty([n, 0, 0, 0, 0])
	}

	/// A `Paged` with a handful of elements past its second page boundary.
	fn spanning_pages<T>(make: impl Fn(u32) -> T) -> (Paged<T>, usize) {
		let count = page_len::<T>() * 2 + 3;
		let mut out = Paged::default();
		for i in 0..count {
			out.try_push(make(i as u32))
				.expect("a few pages always fit");
		}
		(out, count)
	}

	#[test]
	fn a_page_fits_inside_the_target_and_the_next_one_up_would_not() {
		// The whole point of the type is a bounded largest-single-request. If
		// the rounding ever went the other way a "page" would be two
		// megabytes.
		assert!(page_len::<Twenty>() * size_of::<Twenty>() <= TARGET_PAGE_BYTES);
		assert!(page_len::<Twenty>() * 2 * size_of::<Twenty>() > TARGET_PAGE_BYTES);
		assert!(
			page_len::<Twenty>().is_power_of_two(),
			"indexing is shift+mask"
		);
		// 20 bytes: 32,768 elements, 640 KB. Spelled out so a change to
		// `TARGET_PAGE_BYTES` shows up as a number someone has to agree with.
		assert_eq!(page_len::<Twenty>(), 32_768);
	}

	#[test]
	fn indexing_is_exact_across_page_boundaries() {
		// A block-boundary slip in the shift or the mask reads the right *kind*
		// of value from the wrong slot, so this checks every element rather
		// than the ends. The boundaries are where it would go wrong.
		let (paged, count) = spanning_pages(twenty);
		assert_eq!(paged.len(), count);
		for i in 0..count {
			assert_eq!(paged.get(i), Some(&twenty(i as u32)), "index {i}");
		}
		assert_eq!(paged.get(count), None);
		assert_eq!(paged.get(usize::MAX), None);
	}

	#[test]
	fn iteration_visits_every_element_in_insertion_order() {
		let (paged, count) = spanning_pages(twenty);
		let seen: Vec<Twenty> = paged.iter().copied().collect();
		assert_eq!(seen.len(), count);
		assert!(seen.iter().enumerate().all(|(i, v)| *v == twenty(i as u32)));
		// The `IntoIterator` impl has to agree with `iter` - two ways to walk
		// the same pages is two chances to get the flattening wrong.
		let borrowed: Vec<Twenty> = (&paged).into_iter().copied().collect();
		assert_eq!(borrowed, seen);
	}

	#[test]
	fn growth_allocates_one_page_and_copies_nothing() {
		// The property the whole type exists for, checked the only way it can
		// be from inside: every page keeps the exact capacity it was reserved
		// with, so no page was ever grown, and full pages are exactly
		// `page_len` so the index arithmetic stays valid.
		let (paged, _) = spanning_pages(twenty);
		assert_eq!(paged.pages.len(), 3);
		for page in &paged.pages {
			assert_eq!(page.capacity(), page_len::<Twenty>());
		}
		let (full, tail) = paged.pages.split_at(paged.pages.len() - 1);
		assert!(full.iter().all(|p| p.len() == page_len::<Twenty>()));
		assert_eq!(tail[0].len(), 3);
	}

	#[test]
	fn an_empty_paged_reads_as_empty_rather_than_panicking() {
		let paged: Paged<Twenty> = Paged::default();
		assert!(paged.is_empty());
		assert_eq!(paged.len(), 0);
		assert_eq!(paged.get(0), None);
		assert_eq!(paged.iter().count(), 0);
	}

	#[test]
	fn a_filled_array_is_reachable_and_writable_at_every_index() {
		// `try_filled` is what the list inventory uses, and it is written by
		// index rather than appended - so a slot that reads back as someone
		// else's is the failure mode, and it would not be visible from any
		// single index.
		let len = page_len::<Twenty>() * 2 + 7;
		let mut paged = Paged::try_filled(len, twenty(0)).expect("a few pages fit");
		assert_eq!(paged.len(), len);
		for i in (0..len).rev() {
			*paged.get_mut(i).expect("in range") = twenty(i as u32);
		}
		for i in 0..len {
			assert_eq!(paged.get(i), Some(&twenty(i as u32)), "index {i}");
		}
		assert_eq!(paged.get_mut(len), None);
	}

	#[test]
	fn a_filled_array_keeps_the_one_page_per_allocation_promise() {
		let len = page_len::<Twenty>() * 2 + 7;
		let paged = Paged::try_filled(len, twenty(0)).expect("a few pages fit");
		assert_eq!(paged.pages.len(), 3);
		for page in &paged.pages {
			assert_eq!(
				page.capacity(),
				page_len::<Twenty>(),
				"even the short tail page, so pushing onto a filled array cannot realloc"
			);
		}
		assert_eq!(paged.pages[2].len(), 7);
	}

	#[test]
	fn an_empty_fill_allocates_nothing() {
		let paged: Paged<Twenty> = Paged::try_filled(0, twenty(0)).expect("nothing fits");
		assert_eq!(paged.len(), 0);
		assert_eq!(paged.pages.len(), 0);
	}

	#[test]
	fn try_from_iter_round_trips() {
		let source: Vec<Twenty> = (0..5).map(twenty).collect();
		let paged = Paged::try_from_iter(source.iter().copied()).expect("five fit");
		assert_eq!(paged.iter().copied().collect::<Vec<_>>(), source);
	}
}
