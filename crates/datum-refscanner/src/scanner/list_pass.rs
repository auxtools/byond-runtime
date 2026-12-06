//! The list pass, split into id ranges for [`super::split`]'s threads.
//!
//! Each range gets its own `VictimVisitor`, and the results are joined in range
//! order, which reproduces the serial walk's report exactly: during the list
//! pass the visitor only writes `list_findings`, `list_edges` and `leaking`,
//! and every row for one list comes from the range holding that list.

use std::sync::atomic::{AtomicUsize, Ordering};

use byond_heap::walk::{self, HeapVisitor, HolderKind, TableStats};

use super::{
	VictimVisitor,
	split::{RANGES_PER_THREAD, add_stats},
};

/// One walked range: its index, its stats, and the visitor that saw it.
pub(super) type ListPart = (usize, TableStats, VictimVisitor);

/// The list table cut into ranges, for any number of threads to take from.
pub(super) struct ListRanges {
	count: usize,
	range_len: usize,
	ranges: usize,
	next: AtomicUsize,
}

impl ListRanges {
	/// # Safety
	///
	/// Same as [`super::run`]: symbols resolved, and BYOND stopped.
	pub(super) unsafe fn new(threads: usize) -> Self {
		// No table walks as an empty one: the merge still reports it, with
		// zeroed stats, the way `walk::walk_lists` does.
		let count = walk::list_table_len().unwrap_or(0);
		let range_len = count.div_ceil(threads * RANGES_PER_THREAD).max(1);
		Self {
			count,
			range_len,
			ranges: count.div_ceil(range_len),
			next: AtomicUsize::new(0),
		}
	}

	pub(super) fn ranges(&self) -> usize {
		self.ranges
	}

	/// Walk ranges until none are left, and return the ones this thread took.
	///
	/// # Safety
	///
	/// Same as [`super::run`], and BYOND stays stopped until every thread
	/// calling this has been joined.
	pub(super) unsafe fn drain(&self, tag: u32, data: u32) -> Vec<ListPart> {
		let mut done = Vec::new();
		loop {
			let index = self.next.fetch_add(1, Ordering::Relaxed);
			if index >= self.ranges {
				return done;
			}
			let start = index * self.range_len;
			let mut part = VictimVisitor::new(tag, data);
			// SAFETY: the range lies inside `0..count`, which `list_table_len`
			// returned.
			let stats = unsafe {
				walk::walk_list_range(start..(start + self.range_len).min(self.count), &mut part)
			};
			done.push((index, stats, part));
		}
	}
}

/// Join the walked ranges into `visitor` in range order, whatever order they
/// finished in, then report the table once.
pub(super) fn merge_list_parts(visitor: &mut VictimVisitor, mut parts: Vec<ListPart>) {
	parts.sort_unstable_by_key(|(index, ..)| *index);
	// The edge buffer is about 12 MB on MetaStation; growing it by doubling
	// would copy most of that again.
	visitor
		.list_edges
		.reserve(parts.iter().map(|(_, _, p)| p.list_edges.len()).sum());
	visitor.report.list_findings.reserve(
		parts
			.iter()
			.map(|(_, _, p)| p.report.list_findings.len())
			.sum(),
	);
	let mut stats = TableStats::default();
	for (_, part_stats, part) in parts {
		add_stats(&mut stats, &part_stats);
		visitor
			.report
			.list_findings
			.extend(part.report.list_findings);
		visitor.list_edges.extend(part.list_edges);
		visitor.leaking.extend(part.leaking);
	}
	visitor.table_done(HolderKind::List, &stats);
}
