use crate::{
	ignore,
	resolve::resolve_finding_var_name_live,
	scanner::{
		self, Finding, ListFinding, ListOwner, SuspendedProcFinding, SuspendedProcListOwner,
	},
};
use byond_heap::{
	debug_line, globals, logging,
	resolve::resolve_string,
	symbols::{self, ExtraCatalog, ScanUnit},
};
use parking_lot::Mutex;
use retour::GenericDetour;
use std::{
	cell::Cell,
	sync::{
		OnceLock,
		atomic::{AtomicBool, Ordering},
	},
};

type EraseRefFn = extern "C" fn(u32, u32, u32) -> u8;

// ---------- state ------------------------------------------------------

#[derive(Default)]
pub(crate) struct StoredResults {
	pub(crate) findings: Vec<Finding>,
	pub(crate) list_findings: Vec<ListFinding>,
	pub(crate) list_owners: Vec<ListOwner>,
	pub(crate) suspended_proc_findings: Vec<SuspendedProcFinding>,
	pub(crate) suspended_proc_list_owners: Vec<SuspendedProcListOwner>,
	/// Rows the user's ignore rules took out. Kept apart from the row vecs so a
	/// scan that hid everything still says so.
	pub(crate) hidden_rows: usize,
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
	hidden_rows: 0,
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
				"{phase} list finding: {} index={idx} length={} ref_count={}",
				lf.container,
				lf.length,
				lf.ref_count
			),
			scanner::ListSlot::Assoc => debug_line!(
				"{phase} list finding (assoc value): {} length={} ref_count={}",
				lf.container,
				lf.length,
				lf.ref_count
			),
			scanner::ListSlot::Key(folded) => debug_line!(
				"{phase} list finding (assoc key, folded {folded} element rows): {} length={} \
				 ref_count={}",
				lf.container,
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
				"{phase} list owner: holder_kind={} holder_id={} var_name={} {}",
				owner.holder_kind.as_str(),
				owner.holder_id,
				var_name,
				owner.held,
			),
			scanner::ListOwnerSlot::Vector(idx) => debug_line!(
				"{phase} list owner: holder_kind=list holder_id={} index={} {}",
				owner.holder_id,
				idx,
				owner.held,
			),
			// The key stays a number here: its text can be a player's key, and
			// on Linux these lines go to the server's stderr. The findings the
			// caller asks for carry the text.
			scanner::ListOwnerSlot::AssocValue { key_tag, key_data } => debug_line!(
				"{phase} list owner: holder_kind={} holder_id={} assoc_value key_tag=0x{key_tag:X} \
				 key_data={key_data} {}",
				owner.holder_kind.as_str(),
				owner.holder_id,
				owner.held,
			),
			scanner::ListOwnerSlot::AlistKey => debug_line!(
				"{phase} list owner: holder_kind=alist holder_id={} key {}",
				owner.holder_id,
				owner.held,
			),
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
			"{phase} suspended proc list owner: {} {} @ {}:{} -> {}",
			proc_name,
			proc_slot_label(owner.field, owner.index),
			filename,
			owner.line,
			owner.held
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

fn note_hidden(rows: usize) {
	RESULTS.lock().hidden_rows += rows;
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
	note_hidden(ignore::apply(&mut report));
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
		note_hidden(ignore::apply(&mut pre_report));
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
			let post_hidden = ignore::apply(&mut post_report);
			debug_scan_report("post-erasure", &post_report);
			// Record post findings only when erasure was dirty and pre-scan was
			// empty: means BYOND's pass failed to clean refs we didn't see
			// pre-erasure.
			if clean == 0 && !pre_has_findings && post_report.has_findings() {
				debug_line!(
					"recording post-erasure findings because no pre-erasure findings were seen",
				);
				note_hidden(post_hidden);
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
	use crate::scanner::{Container, HolderKind, ListOwnerSlot, ScanReport};

	/// List keys can be player keys, and debug lines go to the server's stderr.
	#[test]
	fn debug_lines_show_a_text_key_only_as_a_number() {
		use byond_heap::test_heap::{PLANTED_TEXT, heap};
		heap();
		assert_eq!(unsafe { resolve_string(1) }.as_deref(), Some(PLANTED_TEXT));
		let mut report = ScanReport::default();
		for holder_kind in [HolderKind::List, HolderKind::Alist] {
			report.list_owners.push(ListOwner {
				holder_kind,
				holder_id: 9,
				type_id: u32::MAX,
				var_name_id: u32::MAX,
				slot: ListOwnerSlot::AssocValue {
					key_tag: 6,
					key_data: 1,
				},
				held: Container::List(7),
			});
		}
		logging::clear();
		debug_scan_report("live", &report);
		let text = logging::drain().expect("the report writes lines");
		assert!(!text.contains(PLANTED_TEXT), "{text}");
		assert_eq!(
			text.matches("assoc_value key_tag=0x6 key_data=1 list_id=7").count(),
			2,
			"{text}"
		);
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
}
