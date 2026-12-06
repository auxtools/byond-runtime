//! The list pass, split into id ranges and walked on several threads.
//!
//! The list table is about half of a full scan and has to finish before the
//! owner search, so it is the one pass worth splitting.
//! Each range gets its own `VictimVisitor`, and the results are joined in range
//! order, which reproduces the serial walk's report exactly: during the list
//! pass the visitor only writes `list_findings`, `list_edges` and `leaking`,
//! and every row for one list comes from the range holding that list.

use std::{
	num::NonZero,
	panic,
	sync::atomic::{AtomicUsize, Ordering},
	thread,
	time::Instant,
};

use byond_heap::{
	debug_line,
	walk::{self, HeapVisitor, HolderKind, TableStats},
};

use super::VictimVisitor;

/// Equal id ranges are not equal work (the first of 16 took 20 ms against 10
/// to 12 for most others), so cut more ranges than threads and let whichever
/// thread is free take the next one.
const RANGES_PER_THREAD: usize = 8;

/// The most threads the list split was measured with.
const MAX_THREADS: usize = 16;

/// One walked range: its index, its stats, and the visitor that saw it.
pub(super) type ListPart = (usize, TableStats, VictimVisitor);

pub(super) fn list_pass_threads() -> usize {
	thread::available_parallelism()
		.map_or(1, NonZero::get)
		.min(MAX_THREADS)
}

/// Walk the list table on up to `threads` threads, the calling one included,
/// and merge the results into `visitor` as if one thread had walked it.
///
/// # Safety
///
/// Same as [`super::run`]: symbols resolved, and BYOND stopped for the whole
/// call. The helper threads are joined before this returns.
pub(super) unsafe fn walk_lists_split(visitor: &mut VictimVisitor, threads: usize) {
	let t = Instant::now();
	let Some(count) = walk::list_table_len() else {
		visitor.table_done(HolderKind::List, &TableStats::default());
		return;
	};
	let range_len = count.div_ceil(threads * RANGES_PER_THREAD).max(1);
	let ranges = count.div_ceil(range_len);
	let next = AtomicUsize::new(0);
	let (tag, data) = (visitor.leaked_tag, visitor.leaked_data);
	let work = || {
		let mut done = Vec::new();
		loop {
			let index = next.fetch_add(1, Ordering::Relaxed);
			if index >= ranges {
				return done;
			}
			let start = index * range_len;
			let mut part = VictimVisitor::new(tag, data);
			// SAFETY: the range lies inside `0..count`, and the caller keeps
			// BYOND stopped until every helper is joined below.
			let stats =
				unsafe { walk::walk_list_range(start..(start + range_len).min(count), &mut part) };
			done.push((index, stats, part));
		}
	};
	let (parts, started) = thread::scope(|s| {
		// `Scope::spawn` panics when the OS refuses a thread, and a panic here
		// takes DreamDaemon down. This thread drains the ranges too, so a
		// helper that never started only costs speed.
		let helpers: Vec<_> = (1..threads)
			.map_while(|_| thread::Builder::new().spawn_scoped(s, work).ok())
			.collect();
		let started = helpers.len() + 1;
		let mut parts = work();
		for helper in helpers {
			parts.extend(helper.join().unwrap_or_else(|p| panic::resume_unwind(p)));
		}
		(parts, started)
	});
	merge_list_parts(visitor, parts);
	debug_line!(
		"scan lists ({started} threads, {ranges} ranges): {}ms",
		t.elapsed().as_millis()
	);
}

/// Join the walked ranges into `visitor` in range order, whatever order they
/// finished in, then report the table once.
pub(super) fn merge_list_parts(visitor: &mut VictimVisitor, mut parts: Vec<ListPart>) {
	parts.sort_unstable_by_key(|(index, ..)| *index); // The edge buffer is about 12 MB on MetaStation; growing it by doubling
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
		stats.table_count += part_stats.table_count;
		stats.live_objects += part_stats.live_objects;
		stats.skipped_deleting += part_stats.skipped_deleting;
		stats.varblocks += part_stats.varblocks;
		stats.var_entries += part_stats.var_entries;
		visitor
			.report
			.list_findings
			.extend(part.report.list_findings);
		visitor.list_edges.extend(part.list_edges);
		visitor.leaking.extend(part.leaking);
	}
	visitor.table_done(HolderKind::List, &stats);
}
