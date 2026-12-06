//! The per-turf VarBlock walk - a bucket-chain traversal, not a slot table.
//!
//! Every other walk in this crate indexes a dense pointer array. Turf vars do
//! not live in one: BYOND hangs them off a hash table keyed by map cell, and
//! allocates a node only once a turf has a var written away from its type
//! default. So the population is "modified turfs", not every map cell - but it
//! is unbounded upward on a scripted map, which is why every loop here is
//! budgeted rather than trusted.
//!
//! This is what made turf-held lists show up as orphans in the census: a list
//! stored in a turf var had no visited storage class naming it.
//!
//! Deliberately **no `visit_instance`**. That callback promises a live object
//! of `holder.kind` whose byte formula may read its fields, and a tracking node
//! is not a turf - it is a side table about one. Skipping it keeps the instance
//! counts and the `GetServerMemUsage` comparison exactly where they were; this
//! closes an ownership gap, not a byte gap.

use crate::{
	globals,
	raw_types::TurfVarNode,
	walk::{HeapVisitor, Holder, HolderKind, MIN_PLAUSIBLE_PTR, TableStats, walk_varblock},
};

/// Sanity cap on the bucket count. A 937k-cell station needs roughly a million
/// buckets, so this leaves ~4x headroom while still bounding the read at 16 MB.
const MAX_SANE_TURF_BUCKETS: usize = 1 << 22;

/// Per-chain cap. **This is the cycle bound**: a `next` pointer that loops back
/// terminates here rather than spinning, so no visited-set is needed. A real
/// bucket holding 65k colliding turfs would mean the hash is broken anyway.
const MAX_TURF_CHAIN_LEN: u32 = 1 << 16;

/// Total node budget across all buckets, so a table full of cyclic chains
/// cannot run `MAX_TURF_CHAIN_LEN * bucket_count` times.
const MAX_TURF_NODES: u32 = 1 << 22;

/// Whether a bucket count can be the length of a real hash table.
///
/// BYOND masks with `count - 1`, so the count is always a power of two. A
/// mis-resolved global almost never is, which makes this the cheapest available
/// check on a wrong operand index - the failure mode `verify_recipes` exists to
/// catch, caught a second time at runtime.
fn bucket_count_sane(count: usize) -> bool {
	count != 0 && count.is_power_of_two() && count <= MAX_SANE_TURF_BUCKETS
}

/// Walk the per-turf var tracking table: a bucket array of singly-linked nodes,
/// one per turf with a var set away from its type default.
///
/// # Safety
///
/// See the module-level safety contract in [`crate::walk`]: symbols resolved,
/// BYOND quiescent.
pub unsafe fn walk_turfs(visitor: &mut impl HeapVisitor) {
	let t = std::time::Instant::now();
	walk_turfs_inner(visitor);
	debug_line!("scan turfs: {}ms", t.elapsed().as_millis());
}

unsafe fn walk_turfs_inner(visitor: &mut impl HeapVisitor) {
	let mut stats = TableStats::default();
	if !globals::turf_available() {
		visitor.table_done(HolderKind::Turf, &stats);
		return;
	}
	let buckets = *globals::turf_var_table();
	if buckets.is_null() {
		visitor.table_done(HolderKind::Turf, &stats);
		return;
	}
	// The array length is `mask + 1` by construction: BYOND stores the mask,
	// increments the same register, stores that as the count, then shifts it
	// into the malloc size. Reading the mask rather than the count is
	// deliberate - see byond_scan's census catalog.
	let mask = *globals::cell_hash_bucket_mask() as usize;
	let Some(count) = mask.checked_add(1).filter(|c| bucket_count_sane(*c)) else {
		debug_line!("walk_turfs: implausible bucket mask {mask:#X}; skipping");
		visitor.table_done(HolderKind::Turf, &stats);
		return;
	};
	// A 4-byte pointer array, so the caller's `4 * table_count` overhead charge
	// is exactly right. Note BYOND charges 8 * count for this pair of globals
	// because a second, parallel array shares the sizing; we walk only this
	// one.
	stats.table_count = count;

	// On a map big enough that `map_cell_count >= 520192`, BYOND's own lookup
	// truncates the mask to 16 bits, so buckets above 0xFFFF never get
	// populated. Walking them is still in-bounds - they are just
	// guaranteed-empty - so this costs a pointer read each and nothing else.
	let mut budget = MAX_TURF_NODES;
	for i in 0..count {
		let head = *buckets.add(i);
		walk_bucket_chain(head, &mut budget, &mut stats, visitor);
	}
	visitor.table_done(HolderKind::Turf, &stats);
}

/// Walk one bucket's chain.
///
/// Split out from [`walk_turfs_inner`] so a corrupt or cyclic chain can be
/// tested on hand-built nodes - putting a 65k-node cycle in the shared fake
/// heap would poison every other turf assertion's counters.
unsafe fn walk_bucket_chain(
	head: *const TurfVarNode,
	budget: &mut u32,
	stats: &mut TableStats,
	visitor: &mut impl HeapVisitor,
) {
	let mut cur = head;
	let mut steps = 0u32;
	while !cur.is_null() {
		// Same backstop as `walk_varblock`'s: a mis-resolved bucket array would
		// hand back small integers, and dereferencing one faults. Drop the
		// chain rather than the whole table - one bad bucket says nothing
		// about the rest.
		if (cur as usize) < MIN_PLAUSIBLE_PTR {
			debug_line!("walk_turfs: bogus chain pointer {cur:p}; dropping bucket");
			return;
		}
		if steps >= MAX_TURF_CHAIN_LEN || *budget == 0 {
			debug_line!("walk_turfs: chain budget exhausted; dropping rest of bucket");
			return;
		}
		steps += 1;
		*budget -= 1;

		let node = &*cur;
		stats.live_objects += 1;
		// SAFETY: `cur` just passed the bogus-pointer and chain-budget checks
		// above and is about to be dereferenced as `node` on the next line.
		unsafe { visitor.visit_storage_node(HolderKind::Turf, cur as *const u8) };
		// No deletion flag on a tracking node - unlike a datum, there is no
		// mid-deletion state to skip, so `skipped_deleting` stays 0 for this
		// table.
		let holder = Holder {
			kind: HolderKind::Turf,
			id: node.cell,
			// Turfs do have a typepath, but it lives on the map cell record
			// rather than on this node, and reaching it would mean walking a
			// structure the census does not otherwise touch. Reported as "no
			// typepath" instead of guessed.
			type_id: u32::MAX,
		};
		let entries = walk_varblock(&raw const node.var_block, &holder, visitor);
		if entries > 0 {
			stats.varblocks += 1;
			stats.var_entries += entries;
		}
		cur = node.next;
	}
}

#[cfg(test)]
mod tests {
	use super::{
		MAX_SANE_TURF_BUCKETS, MAX_TURF_CHAIN_LEN, MAX_TURF_NODES, bucket_count_sane,
		walk_bucket_chain,
	};
	use crate::{
		raw_types::{TurfVarNode, Value, VarArrayEntry, VarBlock},
		walk::{HeapVisitor, Site, TableStats},
	};

	#[derive(Default)]
	struct Counter {
		values: usize,
	}

	impl HeapVisitor for Counter {
		fn visit_value(&mut self, _site: Site<'_>, _value: Value) {
			self.values += 1;
		}
	}

	#[test]
	fn bucket_count_of_zero_or_non_power_of_two_is_rejected() {
		// BYOND masks with `count - 1`, so a real count is always a power of
		// two. This is the runtime half of the guard against a wrong operand
		// index.
		assert!(bucket_count_sane(1));
		assert!(bucket_count_sane(1024));
		assert!(bucket_count_sane(MAX_SANE_TURF_BUCKETS));
		assert!(!bucket_count_sane(0));
		assert!(!bucket_count_sane(3));
		assert!(!bucket_count_sane(1000));
		assert!(!bucket_count_sane(MAX_SANE_TURF_BUCKETS * 2));
	}

	fn empty_block() -> VarBlock {
		let entries: Vec<VarArrayEntry> = vec![VarArrayEntry {
			var_slot_index: 0,
			var_name_id: 1,
			value_tag: 0x2A,
			value_data: 0,
		}];
		VarBlock {
			var_array_ptr: Box::leak(entries.into_boxed_slice()).as_mut_ptr(),
			var_count: 1,
			var_capacity: 1,
			generation_ctr: 0,
			lock: 0,
			_pad: 0,
			observer_ptr: 0,
		}
	}

	#[test]
	fn turf_chain_cycle_terminates_instead_of_hanging() {
		// A `next` pointing back at its own node. Asserting the budget was
		// *exhausted* rather than merely that we returned: delete the cap and
		// this fails by name instead of as an unattributed CI timeout.
		let node = Box::leak(Box::new(TurfVarNode {
			cell: 1,
			next: std::ptr::null(),
			var_block: empty_block(),
		}));
		node.next = &raw const *node;

		let mut budget = MAX_TURF_NODES;
		let mut stats = TableStats::default();
		let mut visitor = Counter::default();
		unsafe {
			walk_bucket_chain(&raw const *node, &mut budget, &mut stats, &mut visitor);
		}
		assert_eq!(
			MAX_TURF_NODES - budget,
			MAX_TURF_CHAIN_LEN,
			"the per-chain cap, not the global budget, must be what stops a cycle"
		);
		assert_eq!(stats.live_objects, MAX_TURF_CHAIN_LEN as usize);
	}

	#[test]
	fn a_bogus_chain_head_is_skipped_rather_than_dereferenced() {
		// What a mis-resolved bucket array looks like. Dereferencing this
		// faults, so "no values visited and no crash" is the whole assertion.
		let mut budget = MAX_TURF_NODES;
		let mut stats = TableStats::default();
		let mut visitor = Counter::default();
		unsafe {
			walk_bucket_chain(
				0x1234 as *const TurfVarNode,
				&mut budget,
				&mut stats,
				&mut visitor,
			);
		}
		assert_eq!(visitor.values, 0);
		assert_eq!(stats.live_objects, 0);
		assert_eq!(budget, MAX_TURF_NODES);
	}

	#[test]
	fn a_mid_chain_bogus_pointer_drops_the_rest_of_the_bucket() {
		// The first node is real, its `next` is garbage. The good node's rows
		// must still be reported - one bad bucket says nothing about the
		// nodes before it.
		let node = Box::leak(Box::new(TurfVarNode {
			cell: 7,
			next: 0x40 as *const TurfVarNode,
			var_block: empty_block(),
		}));
		let mut budget = MAX_TURF_NODES;
		let mut stats = TableStats::default();
		let mut visitor = Counter::default();
		unsafe {
			walk_bucket_chain(&raw const *node, &mut budget, &mut stats, &mut visitor);
		}
		assert_eq!(visitor.values, 1);
		assert_eq!(stats.live_objects, 1);
	}
}
