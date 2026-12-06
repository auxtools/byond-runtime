use std::{
	cell::Cell,
	sync::{
		OnceLock,
		atomic::{AtomicBool, Ordering},
	},
};

use indexmap::IndexSet;
use parking_lot::Mutex;
use retour::GenericDetour;
use rustc_hash::{FxBuildHasher, FxHashMap, FxHashSet};

use byond_heap::{
	debug_line, globals, logging,
	resolve::{format_assoc_key, resolve_string, resolve_typepath},
	symbols::{self, ExtraCatalog, ScanUnit},
};

use crate::{
	resolve::resolve_finding_var_name_live,
	scanner::{
		self, Finding, ListFinding, ListOwner, SuspendedProcFinding, SuspendedProcListOwner,
	},
};

type FxIndexSet<T> = IndexSet<T, FxBuildHasher>;
type EraseRefFn = extern "C" fn(u32, u32, u32) -> u8;

// ---------- state ------------------------------------------------------

#[derive(Default)]
pub(crate) struct StoredResults {
	pub(crate) findings: Vec<Finding>,
	pub(crate) list_findings: Vec<ListFinding>,
	pub(crate) list_owners: Vec<ListOwner>,
	pub(crate) suspended_proc_findings: Vec<SuspendedProcFinding>,
	pub(crate) suspended_proc_list_owners: Vec<SuspendedProcListOwner>,
}

impl StoredResults {
	pub(crate) fn is_empty(&self) -> bool {
		self.findings.is_empty()
			&& self.list_findings.is_empty()
			&& self.list_owners.is_empty()
			&& self.suspended_proc_findings.is_empty()
			&& self.suspended_proc_list_owners.is_empty()
	}
}

static HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);
pub(crate) static SCAN_ARMED: AtomicBool = AtomicBool::new(false);
pub(crate) static RESULTS: Mutex<StoredResults> = Mutex::new(StoredResults {
	findings: Vec::new(),
	list_findings: Vec::new(),
	list_owners: Vec::new(),
	suspended_proc_findings: Vec::new(),
	suspended_proc_list_owners: Vec::new(),
});
static HOOK: OnceLock<GenericDetour<EraseRefFn>> = OnceLock::new();

thread_local! {
	// Cell<bool> has no Drop, so this is a bare #[thread_local] static: a map
	// worker reads false with no allocation and no cleanup registration, which
	// std::thread::current() cannot promise on a thread std did not spawn.
	static ON_GAME_THREAD: Cell<bool> = const { Cell::new(false) };
}

// ---------- debug scan summary ------------------------------------------

fn format_table_stats(name: &str, stats: &scanner::TableStats) -> String {
	format!(
		"{name}: slots={} live={} skipped_deleting={} varblocks={} vars={}",
		stats.table_count,
		stats.live_objects,
		stats.skipped_deleting,
		stats.varblocks,
		stats.var_entries
	)
}

fn format_global_stats(name: &str, stats: &scanner::TableStats) -> String {
	format!(
		"{name}: slots={} non_null_values={}",
		stats.table_count, stats.live_objects
	)
}

fn debug_scan_report(phase: &str, report: &scanner::ScanReport) {
	debug_line!(
		"{phase} scan summary: findings={} list_findings={} list_owners={} near_misses={} \
		 suspended_procs={} suspended_proc_list_owners={} | {} | {} | {} | {} | {} | {} | {} | {} \
		 | {} | {}",
		report.findings.len(),
		report.list_findings.len(),
		report.list_owners.len(),
		report.near_misses.len(),
		report.suspended_proc_findings.len(),
		report.suspended_proc_list_owners.len(),
		format_global_stats("global_vars", &report.global_vars),
		format_table_stats("datum", &report.datum),
		format_table_stats("atom_a", &report.atom_a),
		format_table_stats("atom_b", &report.atom_b),
		format_table_stats("area", &report.area),
		format_table_stats("image", &report.image),
		format_table_stats("client", &report.client),
		format_table_stats("list", &report.list),
		format_table_stats("turf", &report.turf),
		format_table_stats("alist", &report.alist),
	);

	for finding in &report.findings {
		let var_name = resolve_finding_var_name_live(
			finding.holder_kind,
			finding.holder_id,
			finding.var_name_id,
		);
		debug_line!(
			"{phase} finding: holder_kind={} holder_id={} var_name={}",
			finding.holder_kind.as_str(),
			finding.holder_id,
			var_name
		);
	}

	for lf in &report.list_findings {
		match lf.slot {
			scanner::ListSlot::Vector(idx) => debug_line!(
				"{phase} list finding: list_id={} index={idx} length={} ref_count={}",
				lf.list_id,
				lf.length,
				lf.ref_count
			),
			scanner::ListSlot::Assoc => debug_line!(
				"{phase} list finding (assoc value): list_id={} length={} ref_count={}",
				lf.list_id,
				lf.length,
				lf.ref_count
			),
			scanner::ListSlot::Key(folded) => debug_line!(
				"{phase} list finding (assoc key, folded {folded} element rows): list_id={} \
				 length={} ref_count={}",
				lf.list_id,
				lf.length,
				lf.ref_count
			),
		}
	}

	for owner in &report.list_owners {
		let var_name =
			resolve_finding_var_name_live(owner.holder_kind, owner.holder_id, owner.var_name_id);
		match owner.slot {
			scanner::ListOwnerSlot::Var => debug_line!(
				"{phase} list owner: holder_kind={} holder_id={} var_name={} list_id={}",
				owner.holder_kind.as_str(),
				owner.holder_id,
				var_name,
				owner.list_id,
			),
			scanner::ListOwnerSlot::Vector(idx) => debug_line!(
				"{phase} list owner: holder_kind=list holder_id={} index={} list_id={}",
				owner.holder_id,
				idx,
				owner.list_id,
			),
			scanner::ListOwnerSlot::AssocValue { key_tag, key_data } => {
				let key = unsafe { format_assoc_key(key_tag, key_data) };
				debug_line!(
					"{phase} list owner: holder_kind=list holder_id={} assoc_value key={} \
					 list_id={}",
					owner.holder_id,
					key,
					owner.list_id,
				);
			}
		}
	}

	for miss in &report.near_misses {
		let var_name =
			resolve_finding_var_name_live(miss.holder_kind, miss.holder_id, miss.var_name_id);
		debug_line!(
			"near miss: holder_kind={} holder_id={} var_name={} data matched but tag was 0x{:X}",
			miss.holder_kind.as_str(),
			miss.holder_id,
			var_name,
			miss.value_tag
		);
	}

	for spf in &report.suspended_proc_findings {
		let proc_name = unsafe { resolve_string(spf.proc_path_id) }
			.unwrap_or_else(|| format!("?proc_{}", spf.proc_id));
		let filename = unsafe { resolve_string(spf.filename_id) }.unwrap_or_default();
		debug_line!(
			"{phase} suspended proc: {} {} @ {}:{}",
			proc_name,
			proc_slot_label(spf.field, spf.index),
			filename,
			spf.line
		);
	}

	for owner in &report.suspended_proc_list_owners {
		let proc_name = unsafe { resolve_string(owner.proc_path_id) }
			.unwrap_or_else(|| format!("?proc_{}", owner.proc_id));
		let filename = unsafe { resolve_string(owner.filename_id) }.unwrap_or_default();
		debug_line!(
			"{phase} suspended proc list owner: {} {} @ {}:{} -> list {}",
			proc_name,
			proc_slot_label(owner.field, owner.index),
			filename,
			owner.line,
			owner.list_id
		);
	}
}

/// `arg#1`, `loop#0`, or `.usr` for a slot with no index. Same spelling as
/// `refscanner.dm`'s formatter.
fn proc_slot_label(field: scanner::ProcField, index: u32) -> String {
	if field.is_indexed() {
		format!("{}#{index}", field.as_str())
	} else {
		format!(".{}", field.as_str())
	}
}

// ---------- SSgarbage filter --------------------------------------------

/// Remove list_findings/list_owners whose entire ownership chain terminates at
/// /datum/controller/subsystem/garbage (SSgarbage queues). These are expected
/// noise - not real leaks. Does NOT touch `report.findings` (SSgarbage doesn't
/// hold direct datum-var refs to the victim, only list-mediated ones).
unsafe fn filter_ssgarbage(report: &mut scanner::ScanReport) {
	filter_ssgarbage_with(report, |type_id| unsafe { resolve_typepath(type_id) });
}

/// Pure core of `filter_ssgarbage`, with typepath resolution injected so it's
/// unit-testable against a synthetic report without a live BYOND process.
fn filter_ssgarbage_with(
	report: &mut scanner::ScanReport,
	resolve_typepath: impl Fn(u32) -> Option<String>,
) {
	use scanner::HolderKind;

	// Same type_id can appear in many owners and classification passes, so
	// cache the resolved typepath check instead of resolving it from scratch.
	let mut garbage_type_cache: FxHashMap<u32, bool> = FxHashMap::default();
	let mut is_garbage_datum = |type_id: u32| {
		*garbage_type_cache.entry(type_id).or_insert_with(|| {
			resolve_typepath(type_id)
				.as_deref()
				.map(|tp| tp.contains("subsystem/garbage"))
				.unwrap_or(false)
		})
	};

	let mut owners_by_list_id: FxHashMap<u32, Vec<&scanner::ListOwner>> = FxHashMap::default();
	let mut owned_lists_by_holder_id: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
	for owner in &report.list_owners {
		owners_by_list_id
			.entry(owner.list_id)
			.or_default()
			.push(owner);
		if owner.holder_kind == HolderKind::List {
			owned_lists_by_holder_id
				.entry(owner.holder_id)
				.or_default()
				.push(owner.list_id);
		}
	}

	// Collect list IDs directly owned by a garbage-subsystem datum.
	let mut garbage_lists: FxIndexSet<u32> = report
		.list_owners
		.iter()
		.filter(|o| o.holder_kind == HolderKind::Datum && is_garbage_datum(o.type_id))
		.map(|o| o.list_id)
		.collect();

	if garbage_lists.is_empty() {
		return;
	}

	// BFS: expand through list-in-list ownership down to the victim.
	// A list_owner with holder_kind=List means holder_id contains list_id.
	// We want to collect all list IDs reachable *from* garbage_lists downward.
	let mut frontier: FxIndexSet<u32> = garbage_lists.clone();
	loop {
		let next: FxIndexSet<u32> = frontier
			.iter()
			.filter_map(|holder_id| owned_lists_by_holder_id.get(holder_id))
			.flatten()
			.copied()
			.filter(|list_id| !garbage_lists.contains(list_id))
			.collect();
		if next.is_empty() {
			break;
		}
		garbage_lists.extend(next.iter().copied());
		frontier = next;
	}

	// A sleeping proc is never garbage-chain plumbing, and its owner rows live
	// in their own vec rather than `list_owners`, so the loop below cannot see
	// them. Without this a list held by both the SSgarbage queue and a
	// sleeping proc loses its finding, which is a real leak going quiet.
	//
	// Deliberately narrow: this rescues `list_findings` only. The
	// `list_owners.retain` above keys off `garbage_lists`, so intermediate
	// list-in-list links inside the chain are still dropped - you get the
	// sleeping proc and the leaking list, but a long chain can have a gap in
	// the middle. Widening it means threading these ids through
	// `garbage_lists` too.
	let suspended_owned: FxHashSet<u32> = report
		.suspended_proc_list_owners
		.iter()
		.map(|o| o.list_id)
		.collect();

	// A garbage list is only safe to drop if EVERY recorded owner referencing
	// it is itself part of the garbage chain. A shared list (e.g. also held by
	// an innocent datum's var, not just the SSgarbage queue) still has a real
	// leak path through that innocent owner - keep its finding.
	let purely_garbage: FxHashSet<u32> = garbage_lists
		.iter()
		.copied()
		.filter(|list_id| !suspended_owned.contains(list_id))
		.filter(|&list_id| {
			owners_by_list_id
				.get(&list_id)
				.into_iter()
				.flatten()
				.all(|o| match o.holder_kind {
					HolderKind::Datum => is_garbage_datum(o.type_id),
					HolderKind::List => garbage_lists.contains(&o.holder_id),
					_ => false,
				})
		})
		.collect();

	drop(owned_lists_by_holder_id);
	drop(owners_by_list_id);

	// Drop list_owners that are just garbage-chain plumbing (both the datum
	// terminus and intermediate list-in-list links).
	report.list_owners.retain(|o| {
		(o.holder_kind != HolderKind::List || !garbage_lists.contains(&o.holder_id))
			&& (o.holder_kind != HolderKind::Datum
				|| !garbage_lists.contains(&o.list_id)
				|| !is_garbage_datum(o.type_id))
	});

	// Drop list_findings only for lists with no non-garbage owner path.
	report
		.list_findings
		.retain(|lf| !purely_garbage.contains(&lf.list_id));
}

fn record(report: scanner::ScanReport) {
	let mut r = RESULTS.lock();
	r.findings.extend(report.findings);
	r.list_findings.extend(report.list_findings);
	r.list_owners.extend(report.list_owners);
	r.suspended_proc_findings
		.extend(report.suspended_proc_findings);
	r.suspended_proc_list_owners
		.extend(report.suspended_proc_list_owners);
}

/// The same scan the hook runs, on an object that is still alive, so nothing
/// else can take it and an atom's contents still exist. BYOND deletes those
/// before `erase_ref` runs, which takes any back-reference from an item inside
/// the victim with them.
///
/// # Safety
///
/// Same as [`scanner::run`]: call it from the game thread.
pub(crate) unsafe fn scan_now(tag: u32, data: u32) {
	debug_line!("live scan: tag=0x{:X} data={data}", tag & 0xFF);
	let mut report = scanner::run(tag, data);
	filter_ssgarbage(&mut report);
	debug_scan_report("live", &report);
	record(report);
}

// ---------- hook ---------------------------------------------------------

/// Only the game thread takes the arm. A scan on any other thread (a map-send
/// worker can reach reference count changes on malformed particle data) would
/// read the heap while the game thread keeps changing it, so that erase passes
/// through and the arm stays for the next game-thread erase.
fn take_arm() -> bool {
	// SeqCst to match the Ordering refscanner_arm/refscanner_disarm store
	// with - there's no perf reason for this one swap to be weaker than
	// the rest of the flag's accesses.
	SCAN_ARMED.load(Ordering::SeqCst)
		&& ON_GAME_THREAD.get()
		&& SCAN_ARMED.swap(false, Ordering::SeqCst)
}

extern "C" fn erasure_hook(leaked_tag: u32, leaked_data: u32, refcount: u32) -> u8 {
	unsafe {
		let hook = HOOK
			.get()
			.expect("erasure hook must be initialized before its callback runs");
		if !take_arm() {
			return hook.call(leaked_tag, leaked_data, refcount);
		}

		let leaked_tag_low = leaked_tag & 0xFF;
		debug_line!(
			"erasure hook fired: raw_tag=0x{leaked_tag:X} tag=0x{leaked_tag_low:X} \
			 data={leaked_data} refcount={refcount}"
		);
		let mut pre_report = scanner::run(leaked_tag, leaked_data);
		filter_ssgarbage(&mut pre_report);
		debug_scan_report("pre-erasure", &pre_report);
		let pre_has_findings = pre_report.has_findings();
		if pre_has_findings {
			debug_line!("recording pre-erasure findings for reftracker-style output");
			record(pre_report);
		}

		let clean = hook.call(leaked_tag, leaked_data, refcount);
		debug_line!(
			"erasure returned: clean={clean} raw_tag=0x{leaked_tag:X} tag=0x{leaked_tag_low:X} \
			 data={leaked_data}"
		);

		// Skip the post-scan on a clean erasure with pre-erasure findings:
		// BYOND nulled everything we expected, and doing a second full table
		// walk just to confirm that would double the cold-cache cost for no
		// diagnostic gain. Run the post-scan only when erasure returned dirty
		// (refs survived) or when the pre-scan found nothing (need to see
		// what BYOND's pass may have missed).
		let run_post = clean == 0 || !pre_has_findings;
		if run_post {
			let mut post_report = scanner::run(leaked_tag, leaked_data);
			filter_ssgarbage(&mut post_report);
			debug_scan_report("post-erasure", &post_report);
			// Record post findings only when erasure was dirty and pre-scan was
			// empty: means BYOND's pass failed to clean refs we didn't see
			// pre-erasure.
			if clean == 0 && !pre_has_findings && post_report.has_findings() {
				debug_line!(
					"recording post-erasure findings because no pre-erasure findings were seen",
				);
				record(post_report);
			}
		} else {
			debug_line!(
				"skipping post-erasure scan: erasure was clean and pre-erasure findings recorded",
			);
		}

		if clean != 0 && pre_has_findings {
			debug_line!(
				"BYOND erased all pre-erasure findings; returned findings are \
				 pre-erasure/reftracker-style",
			);
		}

		clean
	}
}

pub(crate) fn install_hook() -> Result<(), String> {
	// Name our debug lines before anything can emit one, so
	// `refscanner_get_debug` keeps the `datum_refscanner: ` prefix it had
	// before the buffer moved into byond_heap. Idempotent - the target is a
	// OnceLock, first call wins.
	logging::set_target("datum_refscanner");
	// compare_exchange rather than load-then-store: BYOND calls DLL exports
	// from one thread so the double-detour this guards against is theoretical,
	// but it's one line to close the race instead of just knowing it's fine.
	// We claim the slot up front and reset it on any failure below so a later
	// refscanner_init() call can still retry.
	if HOOK_INSTALLED
		.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
		.is_err()
	{
		return Ok(());
	}
	let result = try_install_hook();
	if result.is_err() {
		HOOK_INSTALLED.store(false, Ordering::SeqCst);
	}
	result
}

fn try_install_hook() -> Result<(), String> {
	// Resolve every byondcore/libbyond address (scanned where a recipe exists,
	// pinned-build fallback otherwise) before touching any of them.
	//
	// Census on purpose: the turf VarBlock table and the alist table are real
	// reference holders, so a scan that skips them answers "nothing holds this"
	// for a victim parked in a tile var or an alist entry. Costs four extra
	// whole-image scans, once, at load.
	symbols::init_with(ExtraCatalog::Census)?;
	if !globals::byond_base_found() {
		return Err("byondcore not found (module base address unresolved)".to_string());
	}
	// erasure is this crate's sole hard requirement - it's the function we
	// detour, so without it there is nothing to install. Resolution itself
	// stays policy-free (a census tool hooks nothing and must not fail on
	// this), so the check belongs here rather than in `symbols::init`.
	if !symbols::available(ScanUnit::EraseRef) {
		let build = symbols::get().build;
		return Err(format!(
			"erasure hook target unresolved on build {build} (no scanned recipe, and build is not \
			 the pinned one); refusing to arm"
		));
	}
	// Init runs from DM, so this is the game thread. Marked before the hook can
	// fire.
	ON_GAME_THREAD.set(true);
	unsafe {
		let target = globals::erase_ref();
		debug_line!("installing erasure hook at 0x{target:X}");
		if HOOK.get().is_none() {
			// SAFETY: symbol resolution validates this address as BYOND's cdecl
			// erasure function for the active build.
			let target_fn: EraseRefFn = std::mem::transmute(target);
			let hook = GenericDetour::new(target_fn, erasure_hook)
				.map_err(|e| format!("GenericDetour::new: {e}"))?;
			HOOK.set(hook)
				.map_err(|_| "erasure hook storage was initialized concurrently".to_string())?;
		}
		let hook = HOOK
			.get()
			.expect("erasure hook must be stored before it is enabled");
		hook.enable().map_err(|e| format!("hook.enable: {e}"))?;
		let trampoline = hook.trampoline() as *const () as usize;
		debug_line!("erasure hook installed; trampoline=0x{trampoline:X}");
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use scanner::{HolderKind, ListFinding, ListOwner, ListOwnerSlot, ListSlot, ScanReport};

	fn resolver_with_garbage_type(garbage_type_id: u32) -> impl Fn(u32) -> Option<String> {
		move |type_id| {
			if type_id == garbage_type_id {
				Some("/datum/controller/subsystem/garbage".to_string())
			} else {
				Some("/datum/reagents".to_string())
			}
		}
	}

	#[test]
	fn only_the_game_thread_takes_the_arm() {
		ON_GAME_THREAD.set(true);
		SCAN_ARMED.store(true, Ordering::SeqCst);

		let off_thread = std::thread::spawn(take_arm).join().unwrap();
		assert!(!off_thread, "another thread must not take the arm");
		assert!(
			SCAN_ARMED.load(Ordering::SeqCst),
			"and must leave it for the game thread's next erase"
		);

		assert!(take_arm(), "the game thread takes it");
		assert!(!SCAN_ARMED.load(Ordering::SeqCst));
		assert!(!take_arm(), "a second erase finds it unarmed");
	}

	#[test]
	fn shared_list_survives_filtering_but_pure_garbage_list_is_dropped() {
		let mut report = ScanReport::default();

		// list 10: owned by both the garbage subsystem AND an innocent datum -
		// a real leak path exists through the innocent owner, so its finding
		// must survive (this is the bug the old all-owners-dropped logic hit).
		report.list_owners.push(ListOwner {
			holder_kind: HolderKind::Datum,
			holder_id: 1,
			var_name_id: u32::MAX,
			type_id: 100, // garbage subsystem
			list_id: 10,
			slot: ListOwnerSlot::Var,
		});
		report.list_owners.push(ListOwner {
			holder_kind: HolderKind::Datum,
			holder_id: 2,
			var_name_id: 5,
			type_id: 200, // innocent datum
			list_id: 10,
			slot: ListOwnerSlot::Var,
		});
		report.list_findings.push(ListFinding {
			list_id: 10,
			slot: ListSlot::Vector(0),
			length: 1,
			ref_count: 1,
		});

		// list 20: owned ONLY by the garbage subsystem - pure noise, drop it.
		report.list_owners.push(ListOwner {
			holder_kind: HolderKind::Datum,
			holder_id: 1,
			var_name_id: u32::MAX,
			type_id: 100,
			list_id: 20,
			slot: ListOwnerSlot::Var,
		});
		report.list_findings.push(ListFinding {
			list_id: 20,
			slot: ListSlot::Vector(0),
			length: 1,
			ref_count: 1,
		});

		filter_ssgarbage_with(&mut report, resolver_with_garbage_type(100));

		let surviving_lists: Vec<u32> = report.list_findings.iter().map(|lf| lf.list_id).collect();
		assert!(
			surviving_lists.contains(&10),
			"shared list must keep its real leak path"
		);
		assert!(
			!surviving_lists.contains(&20),
			"purely-garbage list should still be filtered"
		);
	}

	#[test]
	fn a_garbage_list_a_sleeping_proc_also_holds_keeps_its_finding() {
		// The sleeping proc's owner rows live in their own vec, so the filter's
		// owner map cannot see them. Without the explicit rescue this list
		// looks purely-garbage and its finding is dropped - a real leak going
		// quiet.
		let mut report = ScanReport::default();
		report.list_owners.push(ListOwner {
			holder_kind: HolderKind::Datum,
			holder_id: 1,
			var_name_id: u32::MAX,
			type_id: 100, // garbage subsystem
			list_id: 10,
			slot: ListOwnerSlot::Var,
		});
		report
			.suspended_proc_list_owners
			.push(SuspendedProcListOwner {
				proc_id: 3,
				proc_path_id: 40,
				filename_id: 41,
				line: 12,
				field: scanner::ProcField::Local,
				index: 0,
				list_id: 10,
			});
		report.list_findings.push(ListFinding {
			list_id: 10,
			slot: ListSlot::Vector(0),
			length: 1,
			ref_count: 1,
		});

		filter_ssgarbage_with(&mut report, resolver_with_garbage_type(100));

		assert_eq!(
			report.list_findings.len(),
			1,
			"a sleeping proc is a real owner, so the list is not purely garbage"
		);
		assert_eq!(
			report.suspended_proc_list_owners.len(),
			1,
			"and the proc's own row is never garbage-chain plumbing"
		);
	}

	#[test]
	fn nested_cycles_and_shared_owners_filter_deterministically() {
		let mut report = ScanReport::default();
		let owner = |holder_kind, holder_id, type_id, list_id| ListOwner {
			holder_kind,
			holder_id,
			var_name_id: u32::MAX,
			type_id,
			list_id,
			slot: ListOwnerSlot::Var,
		};
		let finding = |list_id| ListFinding {
			list_id,
			slot: ListSlot::Vector(0),
			length: 1,
			ref_count: 1,
		};

		report
			.list_owners
			.push(owner(HolderKind::Datum, 1, 100, 10));
		report
			.list_owners
			.push(owner(HolderKind::List, 10, u32::MAX, 20));
		report
			.list_owners
			.push(owner(HolderKind::List, 20, u32::MAX, 10));

		report
			.list_owners
			.push(owner(HolderKind::Datum, 1, 100, 30));
		report
			.list_owners
			.push(owner(HolderKind::List, 30, u32::MAX, 40));
		report
			.list_owners
			.push(owner(HolderKind::Datum, 2, 200, 40));

		report
			.list_findings
			.extend([10, 20, 30, 40, 50].into_iter().map(finding));

		filter_ssgarbage_with(&mut report, resolver_with_garbage_type(100));

		let surviving_lists: Vec<u32> = report
			.list_findings
			.iter()
			.map(|finding| finding.list_id)
			.collect();
		assert_eq!(surviving_lists, vec![40, 50]);
		assert_eq!(report.list_owners.len(), 1);
		assert_eq!(report.list_owners[0].holder_id, 2);
		assert_eq!(report.list_owners[0].list_id, 40);
	}
}
