//! Who still holds one dying `Value`.
//!
//! The traversal itself lives in `byond_heap::walk` - this is the filter that
//! used to be inlined into it. [`VictimVisitor`] sees every value the walk
//! finds and keeps the ones matching the victim, plus every list-to-list edge
//! so [`run`] can expand ownership transitively.

use byond_heap::{
	debug_line,
	raw_types::Value,
	walk::{self, HeapVisitor, Site},
};
use indexmap::IndexSet;
use rustc_hash::{FxBuildHasher, FxHashMap};

// Moved to `byond_heap::walk` with the traversal, but re-exported here because
// `resolve`, `output` and `hook` all name them through this module, and their
// `Serialize` shape is this crate's JSON contract with refscanner.dm (pinned by
// output.rs's wire-contract test).
pub use byond_heap::walk::{
	ALIST_KEY_SLOT, CLIENT_SLOT_A, CLIENT_SLOT_B, CLIENT_SLOT_IMAGES, CLIENT_SLOT_MOB,
	CLIENT_SLOT_SCREEN, CLIENT_SLOT_WORLD, HolderKind, ProcField, TableStats, VIS_CONTENTS_SLOT,
	VIS_LOCS_SLOT,
};

type FxIndexSet<T> = IndexSet<T, FxBuildHasher>;

/// Tag 15 (`0x0F`) is `/list`. Matches `scanner`'s long-standing literal and
/// `globals.rs`'s comment on `list_table_ptr`.
const TAG_LIST: u32 = 15;

/// Debug-only near-miss cap: data matched but the tag didn't. Bounded because a
/// numeric value equal to a datum id matches thousands of slots on a real
/// world.
const MAX_NEAR_MISSES: usize = 8;

#[derive(Debug, Clone)]
pub struct Finding {
	pub holder_kind: HolderKind,
	pub holder_id: u32,
	pub var_name_id: u32,
	/// ObjTypepath index for datum/atom holders; u32::MAX for global vars.
	pub type_id: u32,
}

#[derive(Debug, Clone, Copy)]
pub enum ListSlot {
	Vector(u32),
	Assoc,
	/// Held as an assoc **key**. The `u32` is how many `Vector` rows for the
	/// same list got folded into this one - see
	/// [`VictimVisitor::fold_list_key_rows`].
	Key(u32),
}

#[derive(Debug, Clone, Copy)]
pub enum ListOwnerSlot {
	Var,
	Vector(u32),
	AssocValue { key_tag: u32, key_data: u32 },
}

#[derive(Debug, Clone)]
pub struct ListFinding {
	pub list_id: u32,
	pub slot: ListSlot,
	pub length: u32,
	pub ref_count: u32,
}

/// A datum/atom/global/list slot that holds a tag=15 (list) Value pointing at
/// one of the leaking lists found during the scan.
#[derive(Debug, Clone)]
pub struct ListOwner {
	pub holder_kind: HolderKind,
	pub holder_id: u32,
	/// var_name_id string-table ID; u32::MAX for list-element owners.
	pub var_name_id: u32,
	/// ObjTypepath index; u32::MAX when not applicable.
	pub type_id: u32,
	/// Which leaking list this slot holds.
	pub list_id: u32,
	pub slot: ListOwnerSlot,
}

#[derive(Debug, Clone, Copy)]
struct ListEdge {
	parent_list_id: u32,
	child_list_id: u32,
	slot: ListOwnerSlot,
}

#[derive(Debug, Clone)]
pub struct NearMiss {
	pub holder_kind: HolderKind,
	pub holder_id: u32,
	pub var_name_id: u32,
	pub value_tag: u32,
}

#[derive(Debug, Clone)]
pub struct SuspendedProcFinding {
	pub proc_id: u32,
	/// String ID of the proc path from procdefs[proc_id * 44]; u32::MAX if OOB.
	pub proc_path_id: u32,
	/// String ID for the source filename from EC+0x08; u32::MAX if no context
	/// or no file.
	pub filename_id: u32,
	/// Source line from EC+0x0C; 0 if no context.
	pub line: u32,
	pub field: ProcField,
	/// Which local, argument, loop element or stack slot; u32::MAX when the
	/// field has none ([`ProcField::is_indexed`]).
	pub index: u32,
}

/// A suspended proc slot holding a tag=15 (list) Value pointing at one of the
/// leaking lists. Its own row rather than a [`ListOwner`], because `HolderKind`
/// has no proc variant and folding one in would drop the filename, line, field
/// and local index - which is the whole reason a proc finding is actionable.
#[derive(Debug, Clone)]
pub struct SuspendedProcListOwner {
	pub proc_id: u32,
	pub proc_path_id: u32,
	pub filename_id: u32,
	pub line: u32,
	pub field: ProcField,
	/// Same meaning as [`SuspendedProcFinding::index`].
	pub index: u32,
	/// Which leaking list this slot holds.
	pub list_id: u32,
}

#[derive(Debug, Default)]
pub struct ScanReport {
	pub findings: Vec<Finding>,
	pub list_findings: Vec<ListFinding>,
	pub list_owners: Vec<ListOwner>,
	pub near_misses: Vec<NearMiss>,
	pub suspended_proc_findings: Vec<SuspendedProcFinding>,
	pub suspended_proc_list_owners: Vec<SuspendedProcListOwner>,
	pub datum: TableStats,
	pub atom_a: TableStats,
	pub atom_b: TableStats,
	pub area: TableStats,
	pub image: TableStats,
	pub client: TableStats,
	pub global_vars: TableStats,
	pub list: TableStats,
	pub turf: TableStats,
	pub alist: TableStats,
}

impl ScanReport {
	/// Whether this scan turned up anything reportable. Near-misses don't
	/// count - they're debug-only diagnostics, not findings.
	pub fn has_findings(&self) -> bool {
		!self.findings.is_empty()
			|| !self.list_findings.is_empty()
			|| !self.list_owners.is_empty()
			|| !self.suspended_proc_findings.is_empty()
			|| !self.suspended_proc_list_owners.is_empty()
	}

	fn stats_mut(&mut self, kind: HolderKind) -> &mut TableStats {
		match kind {
			HolderKind::Datum => &mut self.datum,
			HolderKind::AtomA => &mut self.atom_a,
			HolderKind::AtomB => &mut self.atom_b,
			HolderKind::Area => &mut self.area,
			HolderKind::Image => &mut self.image,
			HolderKind::Client => &mut self.client,
			HolderKind::GlobalVar => &mut self.global_vars,
			HolderKind::List => &mut self.list,
			HolderKind::Turf => &mut self.turf,
			HolderKind::Alist => &mut self.alist,
		}
	}
}

/// Collects everything that still points at one victim `Value`.
///
/// Runs over two passes with different state: during the list pass
/// `list_targets` is empty and the visitor only records edges and direct
/// hits; [`expand_owners`] then fills `list_targets` with the transitive
/// leaking set before the instance passes, which is what lets a datum var
/// holding an *intermediate* list be reported as an owner.
struct VictimVisitor {
	leaked_tag: u32,
	leaked_data: u32,
	list_targets: FxIndexSet<u32>,
	list_edges: Vec<ListEdge>,
	/// Lists found to directly contain the victim, in discovery order.
	leaking: FxIndexSet<u32>,
	report: ScanReport,
}

impl VictimVisitor {
	fn new(leaked_tag: u32, leaked_data: u32) -> Self {
		Self {
			leaked_tag,
			leaked_data,
			list_targets: FxIndexSet::default(),
			list_edges: Vec::new(),
			leaking: FxIndexSet::default(),
			report: ScanReport::default(),
		}
	}

	fn matches_victim(&self, tag: u32, data: u32) -> bool {
		tag == self.leaked_tag && data == self.leaked_data
	}

	/// A named slot (VarBlock entry, global slot, client fixed slot): direct
	/// hit, near-miss, or an owner of a leaking list.
	fn named_slot(
		&mut self,
		holder_kind: HolderKind,
		holder_id: u32,
		type_id: u32,
		var_name_id: u32,
		tag: u32,
		data: u32,
		record_near_miss: bool,
	) {
		if self.matches_victim(tag, data) {
			self.report.findings.push(Finding {
				holder_kind,
				holder_id,
				var_name_id,
				type_id,
			});
		} else if record_near_miss
			&& data == self.leaked_data
			&& self.report.near_misses.len() < MAX_NEAR_MISSES
		{
			self.report.near_misses.push(NearMiss {
				holder_kind,
				holder_id,
				var_name_id,
				value_tag: tag,
			});
		}
		if tag == TAG_LIST && self.list_targets.contains(&data) {
			self.report.list_owners.push(ListOwner {
				holder_kind,
				holder_id,
				var_name_id,
				type_id,
				list_id: data,
				slot: ListOwnerSlot::Var,
			});
		}
	}

	/// A slot inside a list: direct hit records the containing list as leaking;
	/// a list-typed value records an edge for the owner BFS.
	fn list_slot(
		&mut self,
		list: &walk::ListRef,
		finding_slot: ListSlot,
		edge_slot: ListOwnerSlot,
		tag: u32,
		data: u32,
	) {
		if self.matches_victim(tag, data) {
			self.report.list_findings.push(ListFinding {
				list_id: list.id,
				slot: finding_slot,
				length: list.length,
				ref_count: list.ref_count,
			});
			self.leaking.insert(list.id);
		}
		if tag == TAG_LIST {
			self.list_edges.push(ListEdge {
				parent_list_id: list.id,
				child_list_id: data,
				slot: edge_slot,
			});
		}
	}

	/// A key found in a `/list`'s assoc tree.
	///
	/// Records the finding and marks the list leaking, but pushes **no**
	/// `ListEdge`, unlike every other list site. A `/list` key's owning
	/// reference is its `vector_part` slot, which the vector pass already
	/// turned into an identical edge; a second edge with the same parent would
	/// emit a duplicate `ListOwner` row, because `expand_list_owner_edges`
	/// only adds a parent to `known` after finishing the round it was found
	/// in.
	fn list_key_slot(&mut self, list: &walk::ListRef, key: Value) {
		// `leaked_tag` is stored pre-masked (see `run`), the raw key tag is
		// not.
		if !self.matches_victim(key.tag & 0xFF, key.data) {
			return;
		}
		self.report.list_findings.push(ListFinding {
			list_id: list.id,
			slot: ListSlot::Key(0),
			length: list.length,
			ref_count: list.ref_count,
		});
		self.leaking.insert(list.id);
	}

	/// Collapse each list's `Vector` rows into its `Key` row, recording how
	/// many were folded. Runs once, from `table_done`, by which point the list
	/// table walk has emitted every row it is going to.
	///
	/// A `/list` stores its assoc keys in `vector_part` alongside plain
	/// elements, so a victim used as a key is found twice: once as
	/// "element #N", once as the key. Reporting both is noise, and "element #N"
	/// is the less useful half.
	///
	/// **Per-list, not per-slot, and that is why the count exists.**
	/// `L += D; L += D; L[D] = 1` puts the victim in two vector slots behind
	/// one tree node, so "which slot is the key" has no answer. Dropping both
	/// rows silently would claim one holder where three references live - and
	/// in a leak hunt that is the dangerous direction, because you fix the key
	/// and the datum still leaks.
	fn fold_list_key_rows(&mut self) {
		let keyed: FxIndexSet<u32> = self
			.report
			.list_findings
			.iter()
			.filter(|f| matches!(f.slot, ListSlot::Key(_)))
			.map(|f| f.list_id)
			.collect();
		if keyed.is_empty() {
			return;
		}
		let mut folded: FxHashMap<u32, u32> = FxHashMap::default();
		self.report.list_findings.retain(|f| {
			let drop = matches!(f.slot, ListSlot::Vector(_)) && keyed.contains(&f.list_id);
			if drop {
				*folded.entry(f.list_id).or_default() += 1;
			}
			!drop
		});
		for f in &mut self.report.list_findings {
			if let ListSlot::Key(count) = &mut f.slot {
				*count = folded.get(&f.list_id).copied().unwrap_or(0);
			}
		}
	}
}

impl VictimVisitor {
	/// Everything `visit_value` does with a value that can matter. Kept out of
	/// line so the walk loops inline only the filter in front of it.
	#[inline(never)]
	fn visit_value_slow(&mut self, site: Site<'_>, value: Value) {
		let tag = value.tag & 0xFF;
		let data = value.data;
		match site {
			Site::Var {
				holder,
				var_name_id,
			} => self.named_slot(
				holder.kind,
				holder.id,
				holder.type_id,
				var_name_id,
				tag,
				data,
				true,
			),
			Site::GlobalSlot { index, var_name_id } => self.named_slot(
				HolderKind::GlobalVar,
				index,
				u32::MAX,
				var_name_id,
				tag,
				data,
				true,
			),
			// Client fixed slots deliberately record no near-misses: there are
			// four of them per client and they hold mob/world refs that collide
			// with a numeric victim constantly.
			Site::ClientFixedSlot { client_id, slot } => self.named_slot(
				HolderKind::Client,
				client_id,
				u32::MAX,
				slot,
				tag,
				data,
				false,
			),
			Site::ListVector { list, index } => self.list_slot(
				list,
				ListSlot::Vector(index),
				ListOwnerSlot::Vector(index),
				tag,
				data,
			),
			// Both halves of the node are checked, independently: `A[D] = D`
			// really is two references and reports as two holders.
			Site::ListAssocValue { list, key } => {
				self.list_slot(
					list,
					ListSlot::Assoc,
					ListOwnerSlot::AssocValue {
						key_tag: key.tag & 0xFF,
						key_data: key.data,
					},
					tag,
					data,
				);
				self.list_key_slot(list, key);
			}
			Site::ProcSlot { proc, field, index } => {
				if self.matches_victim(tag, data) {
					self.report
						.suspended_proc_findings
						.push(SuspendedProcFinding {
							proc_id: proc.proc_id,
							proc_path_id: proc.proc_path_id,
							filename_id: proc.filename_id,
							line: proc.line,
							field,
							index,
						});
				}
				// Same shape as `named_slot`'s owner check, and it only works
				// because the scan walks suspended procs *after*
				// `expand_owners` fills `list_targets` - move that walk above
				// the owner search and every row here quietly vanishes.
				if tag == TAG_LIST && self.list_targets.contains(&data) {
					self.report
						.suspended_proc_list_owners
						.push(SuspendedProcListOwner {
							proc_id: proc.proc_id,
							proc_path_id: proc.proc_path_id,
							filename_id: proc.filename_id,
							line: proc.line,
							field,
							index,
							list_id: data,
						});
				}
			}
			// A real reference holder, and one nothing else in the walk reaches
			// - a `ValueVector` carries no list-table id, so a datum held only
			// by an atom's `vis_contents` used to report as "no refs found".
			//
			// No near-misses, same reasoning as the client fixed slots: these
			// hold atom refs, whose small dense ids collide with a numeric
			// victim constantly.
			Site::VisVector {
				holder,
				which,
				index: _,
			} => self.named_slot(
				holder.kind,
				holder.id,
				holder.type_id,
				which.slot_sentinel(),
				tag,
				data,
				false,
			),
			// An alist entry is a reference holder like any other.
			// `var_name_id` is u32::MAX because an alist entry has a key, not a
			// var name - see `resolve_finding_var_name`, which renders that as
			// no suffix at all.
			//
			// Deliberately *not* `list_slot`: alist ids are their own id space
			// (`walk::Site::AlistValue`), while `leaking`/`list_targets` hold
			// `list_table_ptr` ids. Feeding one to the other would quietly
			// conflate alist #7 with list #7.
			Site::AlistValue { alist_id, key } => {
				self.named_slot(
					HolderKind::Alist,
					alist_id,
					u32::MAX,
					u32::MAX,
					tag,
					data,
					true,
				);
				// An alist key is an owning reference with nowhere else to live
				// - unlike a `/list`, an alist has no vector part, so this
				// is the only site that will ever see it. Missing it made a
				// datum held solely as an alist key report "no refs found".
				//
				// No near-misses: alists exist so numeric keys are allowed, so
				// a numeric key equal to a datum id would collide
				// constantly. Same call the client fixed slots make, for
				// the same reason.
				self.named_slot(
					HolderKind::Alist,
					alist_id,
					u32::MAX,
					ALIST_KEY_SLOT,
					key.tag & 0xFF,
					key.data,
					false,
				);
			}
		}
	}
}

impl HeapVisitor for VictimVisitor {
	/// Runs for every value in the heap, about 15 million on MetaStation, and
	/// about 89% of them cannot matter: the slow path only acts on a value
	/// whose data equals the victim's, on a list-typed value, or on an assoc
	/// key of either kind. Inlining this filter instead of calling the whole
	/// match per value took about 80 ms off a 310 ms scan on both platforms.
	#[inline(always)]
	fn visit_value(&mut self, site: Site<'_>, value: Value) {
		let key_matters = match site {
			Site::ListAssocValue { key, .. } => key.data == self.leaked_data,
			// An alist key holding a leaking list is an owner, see the
			// `AlistValue` arm.
			Site::AlistValue { key, .. } => {
				key.data == self.leaked_data || key.tag & 0xFF == TAG_LIST
			}
			_ => false,
		};
		if value.data != self.leaked_data && value.tag & 0xFF != TAG_LIST && !key_matters {
			return;
		}
		self.visit_value_slow(site, value);
	}

	fn table_done(&mut self, kind: HolderKind, stats: &TableStats) {
		let mut stats = *stats;
		if kind == HolderKind::List {
			// The list table is fully walked by now - vector pass and assoc
			// tree both - so every row a list will produce is already in
			// `list_findings`. Fold before the count below, though it makes no
			// difference to it: `leaking` is per-list either way.
			self.fold_list_key_rows();
			// `list.varblocks` is overloaded in this crate's debug summary to
			// mean "distinct lists directly holding the victim" - lists have
			// no VarBlock, so the walk's count is always 0 here and this is
			// the only writer.
			stats.varblocks = self.leaking.len();
		}
		*self.report.stats_mut(kind) = stats;
	}
}

fn expand_list_owner_edges(
	frontier: &FxIndexSet<u32>,
	known: &mut FxIndexSet<u32>,
	edges: &[ListEdge],
	report: &mut ScanReport,
) -> FxIndexSet<u32> {
	let mut new_owners = FxIndexSet::default();
	for edge in edges {
		if !frontier.contains(&edge.child_list_id) || known.contains(&edge.parent_list_id) {
			continue;
		}
		report.list_owners.push(ListOwner {
			holder_kind: HolderKind::List,
			holder_id: edge.parent_list_id,
			var_name_id: u32::MAX,
			type_id: u32::MAX,
			list_id: edge.child_list_id,
			slot: edge.slot,
		});
		new_owners.insert(edge.parent_list_id);
	}
	known.extend(new_owners.iter().copied());
	new_owners
}

/// Run the full scan for one leak event.
/// Returns all datum/atom/global/list slots that still hold (leaked_tag,
/// leaked_data), plus all slots transitively holding a list that contains the
/// victim (BFS-expanded across arbitrarily deep list-in-list chains).
///
/// # Safety
///
/// Symbols must be resolved and BYOND must not be mutating its tables
/// concurrently - in practice this means calling it from inside the `erasure`
/// hook, which is where the caller already is.
pub unsafe fn run(leaked_tag: u32, leaked_data: u32) -> ScanReport {
	let mut visitor = VictimVisitor::new(leaked_tag & 0xFF, leaked_data);
	// The list pass finds the lists that directly contain the victim and
	// harvests every list-to-list edge on the way past, so the owner search
	// never rescans; then every other pass runs with the search's result.
	split::scan(&mut visitor, split::scan_threads());
	visitor.report
}

/// Expand the lists the list pass found to the full transitive set of lists
/// that (directly or indirectly) contain the victim, recording each owning
/// list on the way, and hand that set to the passes after it as
/// `list_targets`, so vars holding any intermediate list in the chain are
/// reported as owners.
fn expand_owners(visitor: &mut VictimVisitor) {
	let edges = std::mem::take(&mut visitor.list_edges);
	let mut all_leaking = std::mem::take(&mut visitor.leaking);
	if !all_leaking.is_empty() {
		let t = std::time::Instant::now();
		let mut bfs_rounds = 0u32;
		let mut frontier = all_leaking.clone();
		loop {
			let next =
				expand_list_owner_edges(&frontier, &mut all_leaking, &edges, &mut visitor.report);
			if next.is_empty() {
				break;
			}
			frontier = next;
			bfs_rounds += 1;
		}
		debug_line!(
			"scan lists(owner BFS, {bfs_rounds} rounds): {}ms",
			t.elapsed().as_millis()
		);
	}

	visitor.list_targets = all_leaking;
}

/// Every pass after the owner search, on the calling thread, in the order the
/// threaded scan joins its results in. The threaded scan falls back to this
/// when the turf budget runs out.
///
/// # Safety
///
/// Same as [`run`].
unsafe fn walk_holders_serial(visitor: &mut VictimVisitor) {
	walk::walk_globals(visitor);
	walk::walk_instances(visitor);
	walk::walk_clients(visitor);
	walk::walk_suspended_procs(visitor);
	walk::walk_client_waits(visitor);
	// Last, so these can only take near-miss slots the other walks left
	// unused.
	walk::walk_turfs(visitor);
	walk::walk_alists(visitor);
}

mod holder_pass;
mod list_pass;
#[cfg(test)]
mod scan_over_fake_heap;
mod split;

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn owner_bfs_expands_from_prebuilt_edges_once_per_parent() {
		let edges = vec![
			ListEdge {
				parent_list_id: 20,
				child_list_id: 10,
				slot: ListOwnerSlot::Vector(2),
			},
			ListEdge {
				parent_list_id: 30,
				child_list_id: 20,
				slot: ListOwnerSlot::AssocValue {
					key_tag: 6,
					key_data: 123,
				},
			},
			ListEdge {
				parent_list_id: 20,
				child_list_id: 10,
				slot: ListOwnerSlot::Vector(3),
			},
		];
		let mut known = FxIndexSet::from_iter([10]);
		let frontier = FxIndexSet::from_iter([10]);
		let mut report = ScanReport::default();

		let next = expand_list_owner_edges(&frontier, &mut known, &edges, &mut report);
		assert_eq!(next.iter().copied().collect::<Vec<_>>(), vec![20]);
		assert_eq!(known.iter().copied().collect::<Vec<_>>(), vec![10, 20]);
		assert_eq!(report.list_owners.len(), 2);
		assert_eq!(report.list_owners[0].holder_id, 20);
		assert!(matches!(
			report.list_owners[0].slot,
			ListOwnerSlot::Vector(2)
		));
		assert_eq!(report.list_owners[1].holder_id, 20);
		assert!(matches!(
			report.list_owners[1].slot,
			ListOwnerSlot::Vector(3)
		));

		let next = expand_list_owner_edges(&next, &mut known, &edges, &mut report);
		assert_eq!(next.iter().copied().collect::<Vec<_>>(), vec![30]);
		assert_eq!(known.iter().copied().collect::<Vec<_>>(), vec![10, 20, 30]);
		assert!(matches!(
			report.list_owners[2].slot,
			ListOwnerSlot::AssocValue {
				key_tag: 6,
				key_data: 123,
			}
		));

		let next = expand_list_owner_edges(&next, &mut known, &edges, &mut report);
		assert!(next.is_empty());
		assert_eq!(report.list_owners.len(), 3);
	}

	fn test_list(id: u32, length: u32, ref_count: u32) -> walk::ListRef {
		walk::ListRef {
			id,
			length,
			allocated: length,
			ref_count,
			capacity_sane: true,
		}
	}

	fn holder(kind: HolderKind, id: u32, type_id: u32) -> walk::Holder {
		walk::Holder { kind, id, type_id }
	}

	#[test]
	fn var_slot_records_finding_near_miss_and_owner_the_way_the_inline_scan_did() {
		let mut v = VictimVisitor::new(0x21, 4242);
		v.list_targets.insert(99);
		let h = holder(HolderKind::Datum, 7, 3);

		// Exact hit -> finding, no near-miss.
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 11,
			},
			Value {
				tag: 0x21,
				data: 4242,
			},
		);
		// Data matches, tag doesn't -> near-miss only.
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 12,
			},
			Value {
				tag: 0x2A,
				data: 4242,
			},
		);
		// A list value pointing at a targeted list -> owner row.
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 13,
			},
			Value {
				tag: TAG_LIST,
				data: 99,
			},
		);

		assert_eq!(v.report.findings.len(), 1);
		assert_eq!(v.report.findings[0].var_name_id, 11);
		assert_eq!(v.report.findings[0].type_id, 3);
		assert_eq!(v.report.near_misses.len(), 1);
		assert_eq!(v.report.near_misses[0].value_tag, 0x2A);
		assert_eq!(v.report.list_owners.len(), 1);
		assert_eq!(v.report.list_owners[0].list_id, 99);
	}

	#[test]
	fn high_tag_bytes_are_masked_off_before_comparing() {
		// BYOND stores flags in the upper three bytes of `tag`; the walk hands
		// values over unmasked, so the mask has to happen here or an exact hit
		// with flags set would be missed.
		let mut v = VictimVisitor::new(0x21, 4242);
		let h = holder(HolderKind::Datum, 1, 0);
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 5,
			},
			Value {
				tag: 0xDEAD_0021,
				data: 4242,
			},
		);
		assert_eq!(v.report.findings.len(), 1);
	}

	#[test]
	fn client_fixed_slots_record_no_near_misses() {
		let mut v = VictimVisitor::new(0x21, 4242);
		v.visit_value(
			Site::ClientFixedSlot {
				client_id: 0,
				slot: CLIENT_SLOT_MOB,
			},
			Value {
				tag: 0x03,
				data: 4242,
			},
		);
		assert!(v.report.findings.is_empty());
		assert!(
			v.report.near_misses.is_empty(),
			"a client's mob slot collides with numeric victims constantly"
		);
	}

	#[test]
	fn near_misses_stop_at_the_cap() {
		let mut v = VictimVisitor::new(0x21, 4242);
		let h = holder(HolderKind::Datum, 1, 0);
		for i in 0..MAX_NEAR_MISSES as u32 + 5 {
			v.visit_value(
				Site::Var {
					holder: &h,
					var_name_id: i,
				},
				Value {
					tag: 0x2A,
					data: 4242,
				},
			);
		}
		assert_eq!(v.report.near_misses.len(), MAX_NEAR_MISSES);
	}

	#[test]
	fn list_slots_record_findings_and_edges_but_never_owners() {
		let mut v = VictimVisitor::new(0x21, 4242);
		let list = test_list(5, 2, 3);

		v.visit_value(
			Site::ListVector {
				list: &list,
				index: 0,
			},
			Value {
				tag: 0x21,
				data: 4242,
			},
		);
		v.visit_value(
			Site::ListVector {
				list: &list,
				index: 1,
			},
			Value {
				tag: TAG_LIST,
				data: 77,
			},
		);
		v.visit_value(
			Site::ListAssocValue {
				list: &list,
				key: Value { tag: 6, data: 900 },
			},
			Value {
				tag: TAG_LIST,
				data: 88,
			},
		);

		assert_eq!(v.report.list_findings.len(), 1);
		assert_eq!(v.report.list_findings[0].ref_count, 3);
		assert!(matches!(
			v.report.list_findings[0].slot,
			ListSlot::Vector(0)
		));
		assert_eq!(v.leaking.iter().copied().collect::<Vec<_>>(), vec![5]);
		assert_eq!(v.report.list_owners.len(), 0, "owners come from the BFS");

		// Both list-typed values become edges, the assoc one carrying its key.
		assert_eq!(v.list_edges.len(), 2);
		assert_eq!(v.list_edges[0].child_list_id, 77);
		assert_eq!(v.list_edges[1].child_list_id, 88);
		assert!(matches!(v.list_edges[1].slot, ListOwnerSlot::AssocValue {
			key_tag: 6,
			key_data: 900
		}));
	}

	#[test]
	fn list_table_stats_report_distinct_leaking_lists_in_varblocks() {
		let mut v = VictimVisitor::new(0x21, 4242);
		for id in [5, 5, 9] {
			let list = test_list(id, 1, 1);
			v.visit_value(
				Site::ListVector {
					list: &list,
					index: 0,
				},
				Value {
					tag: 0x21,
					data: 4242,
				},
			);
		}
		v.table_done(HolderKind::List, &TableStats {
			table_count: 100,
			live_objects: 40,
			..Default::default()
		});

		assert_eq!(v.report.list_findings.len(), 3, "one row per holding slot");
		assert_eq!(v.report.list.varblocks, 2, "but only two distinct lists");
		assert_eq!(v.report.list.table_count, 100);
	}

	#[test]
	fn suspended_proc_slots_only_record_exact_hits() {
		let mut v = VictimVisitor::new(0x21, 4242);
		let proc = walk::ProcRef {
			proc_id: 3,
			proc_path_id: 40,
			filename_id: 41,
			line: 12,
		};
		v.visit_value(
			Site::ProcSlot {
				proc: &proc,
				field: ProcField::Local,
				index: 2,
			},
			Value {
				tag: 0x21,
				data: 4242,
			},
		);
		v.visit_value(
			Site::ProcSlot {
				proc: &proc,
				field: ProcField::Usr,
				index: u32::MAX,
			},
			Value {
				tag: 0x2A,
				data: 4242,
			},
		);

		assert_eq!(v.report.suspended_proc_findings.len(), 1);
		let f = &v.report.suspended_proc_findings[0];
		assert_eq!(f.field, ProcField::Local);
		assert_eq!(f.index, 2);
		assert_eq!(f.line, 12);
		assert!(
			v.report.near_misses.is_empty(),
			"proc frames never recorded near-misses"
		);
		assert!(
			v.report.suspended_proc_list_owners.is_empty(),
			"a direct hit is not a list owner"
		);
	}

	fn test_proc() -> walk::ProcRef {
		walk::ProcRef {
			proc_id: 3,
			proc_path_id: 40,
			filename_id: 41,
			line: 12,
		}
	}

	#[test]
	fn a_sleeping_proc_slot_holding_a_leaking_list_owns_it() {
		// The hole this change exists for. Before the owner half of the arm, a
		// datum sitting inside a list that only a sleeping proc holds produced
		// no row at all, and the victim read as unreferenced.
		let mut v = VictimVisitor::new(0x21, 4242);
		v.list_targets.insert(99);
		let proc = test_proc();

		v.visit_value(
			Site::ProcSlot {
				proc: &proc,
				field: ProcField::Local,
				index: 4,
			},
			Value {
				tag: TAG_LIST,
				data: 99,
			},
		);

		assert_eq!(v.report.suspended_proc_list_owners.len(), 1);
		let owner = &v.report.suspended_proc_list_owners[0];
		assert_eq!(owner.proc_id, 3);
		assert_eq!(owner.proc_path_id, 40);
		assert_eq!(owner.filename_id, 41);
		assert_eq!(owner.line, 12);
		assert_eq!(owner.field, ProcField::Local);
		assert_eq!(owner.index, 4);
		assert_eq!(owner.list_id, 99);
		assert!(
			v.report.suspended_proc_findings.is_empty(),
			"the slot holds a list, not the victim"
		);
	}

	#[test]
	fn a_sleeping_proc_slot_holding_an_untargeted_list_owns_nothing() {
		// Every proc frame on a live world holds lists. Only the ones in
		// `list_targets` are on a path to the victim.
		let mut v = VictimVisitor::new(0x21, 4242);
		v.list_targets.insert(99);
		let proc = test_proc();

		v.visit_value(
			Site::ProcSlot {
				proc: &proc,
				field: ProcField::Src,
				index: u32::MAX,
			},
			Value {
				tag: TAG_LIST,
				data: 100,
			},
		);

		assert!(v.report.suspended_proc_list_owners.is_empty());
	}

	#[test]
	fn a_turf_var_holding_the_victim_is_a_finding() {
		// Turf values arrive as ordinary `Site::Var`s off `walk_varblock`, so a
		// turf holder must report like any other var. Whether the scan walks
		// turfs at all is `scan_over_fake_heap`'s job.
		let mut v = VictimVisitor::new(0x21, 4242);
		let h = holder(HolderKind::Turf, 14732, u32::MAX);

		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 11,
			},
			Value {
				tag: 0x21,
				data: 4242,
			},
		);

		assert_eq!(v.report.findings.len(), 1);
		let f = &v.report.findings[0];
		assert_eq!(f.holder_kind, HolderKind::Turf);
		assert_eq!(f.holder_id, 14732, "turf holder id is the map cell");
		assert_eq!(
			f.var_name_id, 11,
			"turf vars carry real names, unlike alists"
		);
	}

	#[test]
	fn a_datum_held_only_as_an_alist_key_is_a_finding() {
		// The hole this whole change exists for. An alist has no vector part,
		// so its BST node's key is the reference's only home - before the key
		// half of the arm existed, this produced zero findings and the victim
		// read as unreferenced.
		let mut v = VictimVisitor::new(0x21, 4242);

		v.visit_value(
			Site::AlistValue {
				alist_id: 7,
				key: Value {
					tag: 0x21,
					data: 4242,
				},
			},
			// Deliberately *not* the victim: the value half must contribute
			// nothing, or this passes for the wrong reason.
			Value { tag: 0x2A, data: 1 },
		);

		assert_eq!(v.report.findings.len(), 1);
		let f = &v.report.findings[0];
		assert_eq!(f.holder_kind, HolderKind::Alist);
		assert_eq!(f.holder_id, 7);
		assert_eq!(f.var_name_id, ALIST_KEY_SLOT, "keyed, and the key half");
		assert!(
			v.report.near_misses.is_empty(),
			"alist keys record no near-misses - numeric keys are the point of alists"
		);
	}

	#[test]
	fn an_alist_key_holding_a_leaking_list_owns_it() {
		// Mirrors the value-side test below it. A list used as an alist key is
		// still an owner, and must not join the list id space on the way.
		let mut v = VictimVisitor::new(0x21, 4242);
		v.list_targets.insert(99);

		v.visit_value(
			Site::AlistValue {
				alist_id: 7,
				key: Value {
					tag: TAG_LIST,
					data: 99,
				},
			},
			Value { tag: 0x2A, data: 1 },
		);

		assert_eq!(v.report.list_owners.len(), 1);
		let owner = &v.report.list_owners[0];
		assert_eq!(owner.holder_kind, HolderKind::Alist);
		assert_eq!(owner.holder_id, 7);
		assert_eq!(owner.list_id, 99);
		assert!(
			v.leaking.is_empty(),
			"alist ids must never enter `leaking`, which holds list-table ids"
		);
	}

	#[test]
	fn a_list_key_row_replaces_its_vector_rows_and_counts_them() {
		// `L += D; L += D; L[D] = 1` - two element slots behind one tree node.
		// One row survives, and it says how many it stands for, because
		// claiming a single holder here would mean nulling the key and still
		// leaking.
		let mut v = VictimVisitor::new(0x21, 4242);
		let list = test_list(5, 2, 3);
		let victim = Value {
			tag: 0x21,
			data: 4242,
		};

		v.visit_value(
			Site::ListVector {
				list: &list,
				index: 0,
			},
			victim,
		);
		v.visit_value(
			Site::ListVector {
				list: &list,
				index: 1,
			},
			victim,
		);
		v.visit_value(
			Site::ListAssocValue {
				list: &list,
				key: victim,
			},
			Value { tag: 0x2A, data: 1 },
		);
		v.table_done(HolderKind::List, &TableStats::default());

		assert_eq!(v.report.list_findings.len(), 1, "one row per keyed list");
		assert!(
			matches!(v.report.list_findings[0].slot, ListSlot::Key(2)),
			"got {:?}",
			v.report.list_findings[0].slot
		);
		assert_eq!(
			v.report.list.varblocks, 1,
			"still one distinct leaking list"
		);
	}

	#[test]
	fn a_key_and_value_both_matching_report_two_holders() {
		// `A[D] = D` really is two references, so it has to read as two.
		let mut v = VictimVisitor::new(0x21, 4242);
		let victim = Value {
			tag: 0x21,
			data: 4242,
		};

		v.visit_value(
			Site::AlistValue {
				alist_id: 7,
				key: victim,
			},
			victim,
		);

		assert_eq!(v.report.findings.len(), 2);
		assert_eq!(v.report.findings[0].var_name_id, u32::MAX, "the value half");
		assert_eq!(
			v.report.findings[1].var_name_id, ALIST_KEY_SLOT,
			"the key half"
		);
	}

	#[test]
	fn a_list_key_row_is_left_alone_when_no_vector_row_shares_its_list() {
		// A keyed list whose element rows never matched keeps a 0 payload,
		// which `resolve` floors to 1. Guards the fold against inventing a
		// count.
		let mut v = VictimVisitor::new(0x21, 4242);
		let list = test_list(5, 2, 3);

		v.visit_value(
			Site::ListAssocValue {
				list: &list,
				key: Value {
					tag: 0x21,
					data: 4242,
				},
			},
			Value { tag: 0x2A, data: 1 },
		);
		v.table_done(HolderKind::List, &TableStats::default());

		assert_eq!(v.report.list_findings.len(), 1);
		assert!(matches!(v.report.list_findings[0].slot, ListSlot::Key(0)));
	}

	#[test]
	fn an_alist_entry_holding_the_victim_is_a_finding() {
		// The arm this covers used to be `Site::AlistValue { .. } => {}`, so an
		// empty arm fails here rather than silently dropping the holder.
		let mut v = VictimVisitor::new(0x21, 4242);

		v.visit_value(
			Site::AlistValue {
				alist_id: 7,
				key: Value { tag: 6, data: 123 },
			},
			Value {
				tag: 0x21,
				data: 4242,
			},
		);

		assert_eq!(v.report.findings.len(), 1);
		let f = &v.report.findings[0];
		assert_eq!(f.holder_kind, HolderKind::Alist);
		assert_eq!(f.holder_id, 7);
		assert_eq!(
			f.var_name_id,
			u32::MAX,
			"an alist entry is keyed, not named"
		);
	}

	#[test]
	fn an_alist_holding_a_leaking_list_owns_it_without_joining_the_list_id_space() {
		// The wrong-but-compiling failure: routing alists through `list_slot`
		// would put alist #7 into `leaking`, where every later stage reads it
		// as list #7.
		let mut v = VictimVisitor::new(0x21, 4242);
		v.list_targets.insert(99);

		v.visit_value(
			Site::AlistValue {
				alist_id: 7,
				key: Value { tag: 6, data: 123 },
			},
			Value {
				tag: TAG_LIST,
				data: 99,
			},
		);

		assert_eq!(v.report.list_owners.len(), 1);
		let owner = &v.report.list_owners[0];
		assert_eq!(owner.holder_kind, HolderKind::Alist);
		assert_eq!(owner.holder_id, 7);
		assert_eq!(owner.list_id, 99);
		assert!(
			v.leaking.is_empty(),
			"an alist id must never enter the list-table id space"
		);
		assert!(
			v.list_edges.is_empty(),
			"and must never seed the list-to-list owner BFS"
		);
	}
}
