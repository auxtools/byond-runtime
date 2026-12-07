//! End-to-end walk tests against the synthetic heap in `crate::test_heap`.
//!
//! The unit tests next door cover the assoc traversal in isolation. These drive
//! the real `walk_*` entry points over hand-built tables, which is the only way
//! to pin down the things a regex diff can't see: visit *order*, which slots
//! get skipped, and what the per-table stats come out as.
//!
//! Everything shares one heap - see `test_heap` for why.

use crate::{
	raw_types::{RawList, Value},
	test_heap::{
		self, CALLEE_LINE, CALLEE_PROC_ID, DECOY_PROC_ID, GLOBAL_CLIENTS, GLOBAL_MEOW,
		PROC_FILENAME, PROC_ID, TYPE_AREA, TYPE_MACHINE, TYPE_OBJ, TYPE_REAGENTS, VAR_ALIST,
		VAR_HELD_REF, VAR_NAME, VAR_REAGENT_LIST, VICTIM, VIS_LIST, WAITING_PROC_ID, num,
	},
	walk::{
		HeapVisitor, Holder, HolderKind, ListRef, ListWalkStatus, ProcField, Site, TableStats,
		TurfBudget, VisField, alist_table_len, instance_table_len, turf_bucket_count,
		turf_vis_bucket_count, walk_alist_range, walk_alists, walk_client_waits, walk_globals,
		walk_instance_range, walk_instances, walk_lists, walk_suspended_procs, walk_turf_range,
		walk_turf_vis, walk_turf_vis_range, walk_turfs,
	},
};

/// A flattened record of one `visit_value` call, cheap to assert on.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
	Var {
		kind: HolderKind,
		id: u32,
		type_id: u32,
		var_name_id: u32,
		value: (u32, u32),
	},
	Global {
		index: u32,
		var_name_id: u32,
		value: (u32, u32),
	},
	ListVec {
		list_id: u32,
		index: u32,
		value: (u32, u32),
	},
	ListAssoc {
		list_id: u32,
		key: (u32, u32),
		value: (u32, u32),
	},
	AlistAssoc {
		alist_id: u32,
		length: u32,
		ref_count: u32,
		key: (u32, u32),
		value: (u32, u32),
	},
	VisVector {
		kind: HolderKind,
		id: u32,
		which: VisField,
		index: u32,
		value: (u32, u32),
	},
	ProcSlot {
		proc_id: u32,
		filename_id: u32,
		line: u32,
		field: ProcField,
		index: u32,
		value: (u32, u32),
	},
}

#[derive(Default)]
struct Recorder {
	seen: Vec<Seen>,
	lists: Vec<(u32, u32, bool, ListWalkStatus)>, // id, allocated, capacity_sane, status
	instances: Vec<(HolderKind, u32)>,
	storage_nodes: usize,
	stats: Vec<(HolderKind, TableStats)>,
}

impl Recorder {
	fn table(&self, kind: HolderKind) -> TableStats {
		self.stats
			.iter()
			.find(|(k, _)| *k == kind)
			.map(|(_, s)| *s)
			.unwrap_or_else(|| panic!("no table_done for {kind:?}"))
	}
}

impl HeapVisitor for Recorder {
	fn visit_value(&mut self, site: Site<'_>, value: Value) {
		let v = (value.tag, value.data);
		self.seen.push(match site {
			Site::Var {
				holder,
				var_name_id,
			} => Seen::Var {
				kind: holder.kind,
				id: holder.id,
				type_id: holder.type_id,
				var_name_id,
				value: v,
			},
			Site::GlobalSlot { index, var_name_id } => Seen::Global {
				index,
				var_name_id,
				value: v,
			},
			Site::ListVector { list, index } => Seen::ListVec {
				list_id: list.id,
				index,
				value: v,
			},
			Site::ListAssocValue { list, key } => Seen::ListAssoc {
				list_id: list.id,
				key: (key.tag, key.data),
				value: v,
			},
			Site::AlistValue { alist, key } => Seen::AlistAssoc {
				alist_id: alist.id,
				length: alist.length,
				ref_count: alist.ref_count,
				key: (key.tag, key.data),
				value: v,
			},
			Site::VisVector {
				holder,
				which,
				index,
			} => Seen::VisVector {
				kind: holder.kind,
				id: holder.id,
				which,
				index,
				value: v,
			},
			Site::ProcSlot { proc, field, index } => Seen::ProcSlot {
				proc_id: proc.proc_id,
				filename_id: proc.filename_id,
				line: proc.line,
				field,
				index,
				value: v,
			},
			Site::ClientFixedSlot { .. } => {
				unreachable!("fake heap marks the client table unavailable")
			}
		});
	}

	fn visit_list(&mut self, list: &ListRef, _raw: &RawList, status: ListWalkStatus) {
		self.lists
			.push((list.id, list.allocated, list.capacity_sane, status));
	}

	unsafe fn visit_instance(&mut self, holder: &Holder, _instance: *const u8) {
		self.instances.push((holder.kind, holder.id));
	}

	unsafe fn visit_storage_node(&mut self, _kind: HolderKind, _node: *const u8) {
		self.storage_nodes += 1;
	}

	fn table_done(&mut self, kind: HolderKind, stats: &TableStats) {
		self.stats.push((kind, *stats));
	}
}

fn record_lists() -> Recorder {
	test_heap::heap();
	let mut r = Recorder::default();
	unsafe { walk_lists(&mut r) };
	r
}

fn record_instances() -> Recorder {
	test_heap::heap();
	let mut r = Recorder::default();
	unsafe { walk_instances(&mut r) };
	r
}

fn record_turfs() -> Recorder {
	test_heap::heap();
	let mut r = Recorder::default();
	unsafe { walk_turfs(&mut r) };
	r
}

fn record_alists() -> Recorder {
	test_heap::heap();
	let mut r = Recorder::default();
	unsafe { walk_alists(&mut r) };
	r
}

fn add_stats(sum: &mut TableStats, part: TableStats) {
	sum.table_count += part.table_count;
	sum.live_objects += part.live_objects;
	sum.skipped_deleting += part.skipped_deleting;
	sum.varblocks += part.varblocks;
	sum.var_entries += part.var_entries;
}

#[test]
fn one_slot_instance_ranges_see_what_the_whole_table_walk_sees() {
	let whole = record_instances();
	let mut ranges = Recorder::default();
	for kind in [
		HolderKind::Datum,
		HolderKind::AtomA,
		HolderKind::AtomB,
		HolderKind::Area,
		HolderKind::Image,
	] {
		let mut sum = TableStats::default();
		for id in 0..unsafe { instance_table_len(kind) }.unwrap_or(0) {
			add_stats(&mut sum, unsafe {
				walk_instance_range(kind, id..id + 1, &mut ranges)
			});
		}
		assert_eq!(format!("{sum:?}"), format!("{:?}", whole.table(kind)));
	}
	assert_eq!(ranges.seen, whole.seen);
	assert_eq!(ranges.instances, whole.instances);
}

#[test]
fn one_bucket_turf_ranges_see_what_the_whole_table_walk_sees() {
	let whole = record_turfs();
	let mut ranges = Recorder::default();
	let budget = TurfBudget::new();
	let mut sum = TableStats::default();
	for bucket in 0..unsafe { turf_bucket_count() }.expect("fake heap has a turf table") {
		add_stats(&mut sum, unsafe {
			walk_turf_range(bucket..bucket + 1, &budget, &mut ranges)
		});
	}
	assert_eq!(
		format!("{sum:?}"),
		format!("{:?}", whole.table(HolderKind::Turf))
	);
	assert_eq!(ranges.seen, whole.seen);
	// The census charges each tracking node's bytes through this callback.
	assert_eq!(ranges.storage_nodes, test_heap::heap().turf_nodes);
	assert_eq!(ranges.storage_nodes, whole.storage_nodes);
	assert!(!budget.cut());
}

#[test]
fn one_slot_alist_ranges_see_what_the_whole_table_walk_sees() {
	let whole = record_alists();
	let mut ranges = Recorder::default();
	let mut sum = TableStats::default();
	for id in 0..unsafe { alist_table_len() }.expect("fake heap has an alist table") {
		add_stats(&mut sum, unsafe {
			walk_alist_range(id..id + 1, &mut ranges)
		});
	}
	assert_eq!(
		format!("{sum:?}"),
		format!("{:?}", whole.table(HolderKind::Alist))
	);
	assert_eq!(ranges.seen, whole.seen);
}

#[test]
fn turf_walk_follows_bucket_chains_in_order() {
	let r = record_turfs();
	// Bucket 0 is empty, bucket 1 collides (cell 5 then cell 9), bucket 2 holds
	// a node with no rows, bucket 3's head is garbage and must contribute
	// nothing. Turf vars arrive as ordinary `Site::Var`, so the var histogram
	// picks them up for free - that is why there is no turf-specific Site
	// variant.
	assert_eq!(r.seen, vec![
		Seen::Var {
			kind: HolderKind::Turf,
			id: 5,
			type_id: u32::MAX,
			var_name_id: VAR_HELD_REF,
			value: (VICTIM.tag, VICTIM.data),
		},
		Seen::Var {
			kind: HolderKind::Turf,
			id: 5,
			type_id: u32::MAX,
			var_name_id: VAR_REAGENT_LIST,
			value: (15, 1),
		},
		Seen::Var {
			kind: HolderKind::Turf,
			id: 9,
			type_id: u32::MAX,
			var_name_id: VAR_NAME,
			value: (6, 7),
		},
	]);
}

#[test]
fn turf_table_stats_count_buckets_nodes_and_rows() {
	let shape = test_heap::heap();
	let stats = record_turfs().table(HolderKind::Turf);
	// `table_count` is buckets, not nodes: it feeds the census's `4 *
	// table_count` pointer-array charge, and the bucket array is what those 4
	// bytes buy.
	assert_eq!(stats.table_count, shape.turf_buckets);
	assert_eq!(stats.live_objects, shape.turf_nodes);
	// The empty-VarBlock node is counted as a node but not as a walked block.
	assert_eq!(stats.varblocks, shape.turf_walked_varblocks);
	assert_eq!(stats.var_entries, 3);
	// Tracking nodes have no mid-deletion state, unlike datums.
	assert_eq!(stats.skipped_deleting, 0);
}

#[test]
fn turfs_never_report_instances() {
	// `visit_instance` promises a live object of `holder.kind` whose byte
	// formula may read its fields. A tracking node is not a turf, so emitting
	// one would silently move `total_instances` and break the
	// GetServerMemUsage comparison.
	assert!(record_turfs().instances.is_empty());
}

#[test]
fn alist_walk_visits_bst_values_in_the_same_order_as_lists() {
	let r = record_alists();
	// Right subtree, then the node, then left - the same order the list assoc
	// walker uses, because it is literally the same function.
	assert_eq!(r.seen, vec![
		Seen::AlistAssoc {
			alist_id: 0,
			length: 3,
			ref_count: 1,
			key: (6, 912),
			value: (VICTIM.tag, VICTIM.data),
		},
		Seen::AlistAssoc {
			alist_id: 0,
			length: 3,
			ref_count: 1,
			key: (6, 911),
			value: (0x2A, 2),
		},
		Seen::AlistAssoc {
			alist_id: 0,
			length: 3,
			ref_count: 1,
			key: (6, 910),
			value: (0x2A, 1),
		},
		// alist 1 is a free slot (null record) and is skipped entirely.
		// alist 2: the right-hand node first, then the root.
		Seen::AlistAssoc {
			alist_id: 2,
			length: 2,
			ref_count: 1,
			key: (6, 914),
			value: (0x55, 0),
		},
		Seen::AlistAssoc {
			alist_id: 2,
			length: 2,
			ref_count: 1,
			key: (6, 913),
			value: (15, 0),
		},
	]);
}

#[test]
fn alist_table_stats_count_slots_and_live_records() {
	let shape = test_heap::heap();
	let stats = record_alists().table(HolderKind::Alist);
	assert_eq!(stats.table_count, shape.alist_slots);
	assert_eq!(stats.live_objects, shape.live_alists);
	assert_eq!(stats.var_entries, 5);
}

fn record_turf_vis() -> Recorder {
	test_heap::heap();
	let mut r = Recorder::default();
	unsafe { walk_turf_vis(&mut r) };
	r
}

#[test]
fn turf_vis_walk_reads_both_vectors_of_every_chained_node() {
	// Bucket 1 collides (cell 25 with no vectors, then cell 21), bucket 2's
	// head is garbage and contributes nothing. Cell 21's `vis_contents` holds
	// the victim, which no other storage class in the fixture can reach.
	let r = record_turf_vis();
	assert_eq!(r.seen, vec![
		Seen::VisVector {
			kind: HolderKind::Turf,
			id: 21,
			which: VisField::Contents,
			index: 0,
			value: (VICTIM.tag, VICTIM.data),
		},
		Seen::VisVector {
			kind: HolderKind::Turf,
			id: 21,
			which: VisField::Locs,
			index: 0,
			value: (0x2A, 9),
		},
	]);
	assert_eq!(
		r.storage_nodes, 0,
		"a tracking node is not a turf var node, and the census must not charge it"
	);
}

#[test]
fn one_bucket_turf_vis_ranges_see_what_the_whole_table_walk_sees() {
	let whole = record_turf_vis();
	let mut ranges = Recorder::default();
	let budget = TurfBudget::new();
	for bucket in 0..unsafe { turf_vis_bucket_count() }.expect("fake heap has a tracking table") {
		unsafe { walk_turf_vis_range(bucket..bucket + 1, &budget, &mut ranges) };
	}
	assert_eq!(ranges.seen, whole.seen);
	assert!(!budget.cut());
}

#[test]
fn turf_vis_walk_counts_buckets_from_the_shared_mask() {
	let shape = test_heap::heap();
	assert_eq!(
		unsafe { turf_vis_bucket_count() },
		Some(shape.turf_buckets),
		"both per-cell tables are sized by one mask"
	);
}

#[test]
fn list_walk_visits_every_element_then_the_assoc_tree() {
	let r = record_lists();
	assert_eq!(r.seen, vec![
		// list 0: both vector elements, in index order
		Seen::ListVec {
			list_id: 0,
			index: 0,
			value: (0x2A, 1)
		},
		Seen::ListVec {
			list_id: 0,
			index: 1,
			value: (15, 1)
		},
		// list 1: vector first, then its assoc value
		Seen::ListVec {
			list_id: 1,
			index: 0,
			value: (VICTIM.tag, VICTIM.data)
		},
		Seen::ListVec {
			list_id: 1,
			index: 1,
			value: (6, 900)
		},
		Seen::ListAssoc {
			list_id: 1,
			key: (6, 900),
			value: (15, 2)
		},
		// lists 2 and 3 contribute nothing - empty, and over capacity. List 2
		// carries an assoc tree that stays unvisited on purpose: keys live in
		// `vector_part`, so length 0 with a non-null `assoc_part` is an
		// inconsistent slot, and `walk_assoc_tree` null-checks its nodes but
		// does not sanity-check the pointers.
		// list 4 is walkable even though its capacity is absurd
		Seen::ListVec {
			list_id: 4,
			index: 0,
			value: (0x2A, 5)
		},
		// lists 5 and 6 contribute nothing either. 5 carries the *same* assoc
		// tree list 2 does, for the same reason.
	]);
}

#[test]
fn each_list_is_reported_with_the_reason_its_contents_were_skipped() {
	let r = record_lists();
	assert_eq!(r.lists, vec![
		(0, 4, true, ListWalkStatus::Walked),
		(1, 2, true, ListWalkStatus::Walked),
		// Empty is not a failure. Visited so a census can still charge its
		// 24-byte header, and reported apart from the three below so a healthy
		// world does not read as hundreds of thousands of corrupt slots.
		(2, 1, true, ListWalkStatus::Empty),
		// length 900 in a 1-slot allocation: walking it is the crash the guard
		// exists to stop
		(3, 1, true, ListWalkStatus::OverCapacity),
		// walkable, but `allocated` is garbage - a census multiplying by 8 here
		// would book 34 GB, so it is told not to trust the number
		(4, u32::MAX, false, ListWalkStatus::Walked),
		(5, 4, true, ListWalkStatus::NoVector),
		// `length <= allocated` holds here, so only the absurdity check catches
		// it
		(6, 9_000_000, false, ListWalkStatus::LengthAbsurd),
	]);
}

#[test]
fn list_table_stats_count_slots_live_lists_and_walked_elements() {
	let r = record_lists();
	let stats = r.table(HolderKind::List);
	assert_eq!(stats.table_count, test_heap::heap().list_slots);
	assert_eq!(stats.live_objects, 7, "every non-null slot");
	assert_eq!(
		stats.var_entries, 5,
		"2 from list 0, 2 from list 1, 1 from list 4 - nothing from the skipped ones"
	);
}

#[test]
fn datum_walk_skips_null_slots_and_objects_mid_deletion() {
	let r = record_instances();
	let datum_vars: Vec<&Seen> = r
		.seen
		.iter()
		.filter(|s| {
			matches!(s, Seen::Var {
				kind: HolderKind::Datum,
				..
			})
		})
		.collect();

	assert_eq!(datum_vars, vec![
		&Seen::Var {
			kind: HolderKind::Datum,
			id: 0,
			type_id: TYPE_REAGENTS,
			var_name_id: VAR_HELD_REF,
			value: (VICTIM.tag, VICTIM.data),
		},
		&Seen::Var {
			kind: HolderKind::Datum,
			id: 0,
			type_id: TYPE_REAGENTS,
			var_name_id: VAR_REAGENT_LIST,
			value: (15, 1),
		},
		// slot 1 is null, slot 2 is mid-deletion and holds the victim - if the
		// deletion guard ever regresses, its VAR_HELD_REF row shows up here
		&Seen::Var {
			kind: HolderKind::Datum,
			id: 3,
			type_id: TYPE_MACHINE,
			var_name_id: VAR_NAME,
			value: (15, 0),
		},
		&Seen::Var {
			kind: HolderKind::Datum,
			id: 3,
			type_id: TYPE_MACHINE,
			var_name_id: VAR_ALIST,
			value: (0x55, 2),
		},
	]);

	let stats = r.table(HolderKind::Datum);
	let shape = test_heap::heap();
	assert_eq!(stats.table_count, shape.datum_slots);
	assert_eq!(stats.live_objects, shape.live_datums);
	assert_eq!(stats.skipped_deleting, 1);
	assert_eq!(stats.varblocks, shape.walked_datums);
	assert_eq!(stats.var_entries, 4);
}

#[test]
fn a_datum_mid_deletion_is_still_counted_even_though_its_vars_are_skipped() {
	// BYOND's own case 33 skips only null slots, so a census that dropped
	// mid-deletion datums would disagree with GetServerMemUsage on any world
	// with SSgarbage running - and the mismatch would read as a missed table.
	// The VarBlock is a separate question and stays skipped.
	let r = record_instances();
	let reported: Vec<u32> = r
		.instances
		.iter()
		.filter(|(k, _)| *k == HolderKind::Datum)
		.map(|(_, id)| *id)
		.collect();
	assert_eq!(
		reported,
		vec![0, 2, 3],
		"slot 2 is mid-deletion and still counted"
	);

	let stats = r.table(HolderKind::Datum);
	assert_eq!(stats.skipped_deleting, 1);
	assert_eq!(
		stats.varblocks,
		test_heap::heap().walked_datums,
		"but its vars were not walked"
	);
	assert!(
		!r.seen.iter().any(|s| matches!(s, Seen::Var {
			kind: HolderKind::Datum,
			id: 2,
			..
		})),
		"slot 2 holds the victim; seeing its vars means the guard regressed"
	);
}

#[test]
fn instance_walk_reads_the_right_type_offset_per_family() {
	let r = record_instances();
	// obj takes its type id from +64, area from +0. Getting these crossed reads
	// a neighboring field and silently mislabels every instance.
	assert!(r.seen.contains(&Seen::Var {
		kind: HolderKind::AtomA,
		id: 0,
		type_id: TYPE_OBJ,
		var_name_id: VAR_HELD_REF,
		value: (VICTIM.tag, VICTIM.data),
	}));
	assert!(r.seen.contains(&Seen::Var {
		kind: HolderKind::Area,
		id: 0,
		type_id: TYPE_AREA,
		var_name_id: VAR_NAME,
		value: (6, 7),
	}));
}

#[test]
fn unavailable_tables_report_zeroed_stats_instead_of_being_dereferenced() {
	let r = record_instances();
	// atom_b and image have a 0 base on the fake heap. Reading them would
	// fault; the contract is that they still get a table_done so a caller can
	// tell "empty" from "not scanned" via the coverage report.
	for kind in [HolderKind::AtomB, HolderKind::Image] {
		let stats = r.table(kind);
		assert_eq!(stats.table_count, 0);
		assert_eq!(stats.live_objects, 0);
	}
}

#[test]
fn instance_walk_order_is_datums_then_obj_mob_area_image() {
	let r = record_instances();
	let order: Vec<HolderKind> = r.stats.iter().map(|(k, _)| *k).collect();
	assert_eq!(
		order,
		vec![
			HolderKind::Datum,
			HolderKind::AtomA,
			HolderKind::AtomB,
			HolderKind::Area,
			HolderKind::Image,
		],
		"refscanner's output ordering depends on this"
	);
}

#[test]
fn vis_vectors_are_walked_after_the_varblock_of_the_same_instance() {
	// Order is load-bearing: both are distance-1 roots for the census's owner
	// BFS and the first edge to reach a list wins the label, so a real var name
	// has to beat `vis_contents[0]` on the same atom.
	let r = record_instances();
	let obj_rows: Vec<&Seen> = r
		.seen
		.iter()
		.filter(|s| {
			matches!(
				s,
				Seen::Var {
					kind: HolderKind::AtomA,
					..
				} | Seen::VisVector {
					kind: HolderKind::AtomA,
					..
				}
			)
		})
		.collect();
	assert_eq!(obj_rows, vec![
		&Seen::Var {
			kind: HolderKind::AtomA,
			id: 0,
			type_id: TYPE_OBJ,
			var_name_id: VAR_HELD_REF,
			value: (VICTIM.tag, VICTIM.data),
		},
		&Seen::VisVector {
			kind: HolderKind::AtomA,
			id: 0,
			which: VisField::Contents,
			index: 0,
			value: (15, VIS_LIST),
		},
		&Seen::VisVector {
			kind: HolderKind::AtomA,
			id: 0,
			which: VisField::Locs,
			index: 0,
			value: (VICTIM.tag, VICTIM.data),
		},
	]);
}

#[test]
fn a_vis_vector_reference_is_reachable_by_no_other_storage_class() {
	// `VIS_LIST` is not in the fake list table and no var holds it, so before
	// this traversal existed nothing in the walk could see it at all. That is
	// exactly the orphan case the pass was added to close.
	let r = record_instances();
	let reached_vis_list = r.seen.iter().any(|s| match s {
		Seen::VisVector { value, .. } => *value == (15, VIS_LIST),
		_ => false,
	});
	assert!(reached_vis_list, "the vis_contents list was never visited");
	let by_anything_else = r.seen.iter().any(|s| match s {
		Seen::VisVector { .. } => false,
		Seen::Var { value, .. }
		| Seen::Global { value, .. }
		| Seen::ListVec { value, .. }
		| Seen::ListAssoc { value, .. }
		| Seen::AlistAssoc { value, .. }
		| Seen::ProcSlot { value, .. } => *value == (15, VIS_LIST),
	});
	assert!(
		!by_anything_else,
		"the test loses its point if another storage class also holds VIS_LIST"
	);
}

#[test]
fn an_area_is_not_asked_for_vis_vectors_it_does_not_have() {
	// An area is 60 bytes; obj's +80/+84 would read past the end of one. The
	// scan spec makes the pair optional precisely so this cannot happen.
	let r = record_instances();
	assert!(
		!r.seen.iter().any(|s| matches!(s, Seen::VisVector {
			kind: HolderKind::Area,
			..
		})),
		"areas have no vis_contents/vis_locs"
	);
}

#[test]
fn global_walk_pairs_values_with_their_names_and_skips_dead_slots_in_stats() {
	test_heap::heap();
	let mut r = Recorder::default();
	unsafe { walk_globals(&mut r) };

	assert_eq!(r.seen, vec![
		Seen::Global {
			index: 0,
			var_name_id: GLOBAL_CLIENTS,
			value: (15, 0)
		},
		Seen::Global {
			index: 1,
			var_name_id: GLOBAL_MEOW,
			value: (VICTIM.tag, VICTIM.data)
		},
		Seen::Global {
			index: 2,
			var_name_id: 0,
			value: (0, 0)
		},
	]);

	let stats = r.table(HolderKind::GlobalVar);
	assert_eq!(stats.table_count, test_heap::heap().global_slots);
	assert_eq!(stats.var_entries, test_heap::heap().global_slots);
	assert_eq!(stats.live_objects, 2, "the (0,0) slot is not live");
}

#[test]
fn a_waiting_proc_is_walked_and_a_free_wait_slot_is_not() {
	// Slot 0 is free and still carries the victim's bits; seeing VICTIM before
	// the live entry's frame means the null-frame skip is gone.
	test_heap::heap();
	let mut r = Recorder::default();
	unsafe { walk_client_waits(&mut r) };

	let at = |field, value: Value| Seen::ProcSlot {
		proc_id: WAITING_PROC_ID,
		filename_id: u32::MAX,
		line: 0,
		field,
		index: u32::MAX,
		value: (value.tag, value.data),
	};
	let null = Value { tag: 0, data: 0 };
	assert_eq!(r.seen, vec![
		at(ProcField::Usr, null),
		at(ProcField::Src, null),
		at(ProcField::WaitValue, VICTIM),
		at(ProcField::WaitOwner, Value { tag: 5, data: 0 }),
	]);
}

#[test]
fn a_sleeping_chain_is_walked_slot_by_slot_and_frame_by_frame() {
	// The buffer is `[decoy, frame, null]` with front=1, so this pins several
	// things at once: `front` is honoured (seeing DECOY_PROC_ID means it was
	// not), the null slot above the frame is skipped rather than dereferenced,
	// every slot comes out in the order `walk_proc_instance` emits them, the
	// `block()` loop's counter block is skipped even though it holds the
	// victim's bits, the running loop stops at its length rather than its
	// capacity, and the callee one level down the chain is reached.
	test_heap::heap();
	let mut r = Recorder::default();
	unsafe { walk_suspended_procs(&mut r) };

	let at = |proc_id, line, field, index, value: Value| Seen::ProcSlot {
		proc_id,
		filename_id: PROC_FILENAME,
		line,
		field,
		index,
		value: (value.tag, value.data),
	};
	let outer = |field, index, value| at(PROC_ID, 12, field, index, value);
	let callee = |field, index, value| at(CALLEE_PROC_ID, CALLEE_LINE, field, index, value);
	let null = Value { tag: 0, data: 0 };
	let list = |data| Value { tag: 15, data };
	assert_eq!(r.seen, vec![
		outer(ProcField::Usr, u32::MAX, VICTIM),
		outer(ProcField::Src, u32::MAX, list(1)),
		outer(ProcField::Arg, 0, num(7)),
		outer(ProcField::Dot, u32::MAX, list(0)),
		outer(ProcField::Cache, u32::MAX, num(1)),
		outer(ProcField::CacheKey, u32::MAX, num(2)),
		outer(ProcField::Local, 0, null),
		outer(ProcField::Local, 1, list(3)),
		outer(ProcField::Stack, 0, num(3)),
		outer(ProcField::Loop, 0, num(4)),
		outer(ProcField::Loop, 1, list(1)),
		outer(ProcField::OuterLoop, 0, num(6)),
		callee(ProcField::Usr, u32::MAX, null),
		callee(ProcField::Src, u32::MAX, null),
		callee(ProcField::Arg, 0, VICTIM),
		callee(ProcField::Dot, u32::MAX, null),
		callee(ProcField::Cache, u32::MAX, null),
		callee(ProcField::CacheKey, u32::MAX, null),
	]);
	assert!(
		!r.seen.iter().any(|s| matches!(s, Seen::ProcSlot {
			proc_id: DECOY_PROC_ID,
			..
		})),
		"the frame below `front` must never be walked"
	);
}
