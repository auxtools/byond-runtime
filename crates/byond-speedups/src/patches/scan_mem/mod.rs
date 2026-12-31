// SPDX-License-Identifier: MPL-2.0

//! Parallel read-only Part 2 scanner for BYOND's hard-delete `scan_mem`
//! (`flags == 8`) on 516.1687 Linux.
//!
//! Splits `scan_mem` right after `global_values` (`scan_mem_part2_site +
//! 0x13`): Part 1 stays stock BYOND (active proc frames, clients, suspended
//! procs, savefiles, globals), while Part 2 (`atom_b`, `atom_a`, `area`,
//! `datum`, `image`, `list`, `alist`, pending destructor queues, move caches,
//! filter handles, and `turf_var_table`) runs read-only across a persistent
//! worker pool in three early-exiting waves followed by a game-thread erase
//! pass.
//!
//! Behind `BYOND_SPEEDUPS_SCAN_MEM` (`on` / `check` / `off`, default `off`
//! until a live `check` round passes and 516.1694 is wired).

mod install;
mod scan;

use crate::{
	GameThreadCell,
	byond::{self, read, write},
	check::{MismatchLog, bump},
	code::Mode,
};
pub use install::install;
use scan::{
	ApplyOps, ChunkConfig, Hit, RawValue, ScanPool, ScanTables, ScanTarget, TableSlice, apply_hits,
	scan_inline_stages,
};
use std::{
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
	time::Instant,
};

/// Default mode until a live `check`-mode server round passes and 516.1694
/// layout differences are wired.
pub(super) const DEFAULT_MODE: Mode = Mode::Off;

/// Added to `erasure_current_refcount` during `Mode::Check` so stock Part 2
/// scans every table without throwing `GarbageScanFinished`.
const CHECK_BIAS: u32 = 0x1000_0000;

/// Upper bound on walking `pending_destructor_queue_a` during `Mode::Check`
/// verification so a corrupted link can never loop forever.
const MAX_QUEUE_WALK: usize = 1_000_000;

pub(super) type AssocTreeFindFn = unsafe extern "C" fn(usize, u32, u32) -> usize;
pub(super) type AssocTreeDetachFn = unsafe extern "C" fn(usize, usize) -> usize;
pub(super) type AssocTreeRemoveFn = unsafe extern "C" fn(usize, *mut usize) -> usize;
pub(super) type AssocTreeMinFn = unsafe extern "C" fn(usize) -> usize;
pub(super) type AssocTreeSuccessorFn = unsafe extern "C" fn(usize) -> usize;
pub(super) type TurfVarScanFn = unsafe extern "C" fn(u32) -> u32;

pub(super) struct Globals {
	pub threads: usize,
	pub erasure_current_value: usize,
	pub value_tag_base_kind: usize,
	pub erasure_current_refcount: usize,
	pub pending_destructor_queue_a: usize,
	pub pending_destructor_queue_b: usize,
	pub move_cache_table_count: usize,
	pub move_cache_table_ptr: usize,
	pub datum_table_ptr: usize,
	pub datum_table_count: usize,
	pub atom_a_table_ptr: usize,
	pub atom_a_table_count: usize,
	pub atom_b_table_ptr: usize,
	pub atom_b_table_count: usize,
	pub area_table_ptr: usize,
	pub area_table_count: usize,
	pub image_table_ptr: usize,
	pub image_table_count: usize,
	pub list_table_ptr: usize,
	pub list_table_count: usize,
	pub alist_table_ptr: usize,
	pub alist_table_count: usize,
	pub filter_handle_table_ptr: usize,
	pub filter_handle_table_count: usize,
	pub turf_var_table: usize,
	pub cell_hash_bucket_mask: usize,
	pub assoc_tree_find: AssocTreeFindFn,
	pub assoc_tree_detach: AssocTreeDetachFn,
	pub assoc_tree_remove: AssocTreeRemoveFn,
	pub assoc_tree_min: AssocTreeMinFn,
	pub assoc_tree_successor: AssocTreeSuccessorFn,
	pub stock_turf_var_scan: TurfVarScanFn,
}

impl Globals {
	#[inline]
	fn apply_ops(&self) -> ApplyOps {
		ApplyOps {
			assoc_tree_find: self.assoc_tree_find,
			assoc_tree_detach: self.assoc_tree_detach,
			assoc_tree_remove: self.assoc_tree_remove,
			assoc_tree_min: self.assoc_tree_min,
			assoc_tree_successor: self.assoc_tree_successor,
			pending_destructor_queue_a: self.pending_destructor_queue_a,
		}
	}

	unsafe fn snapshot_tables(&self) -> ScanTables {
		unsafe {
			let turf_var_table = read::<usize>(self.turf_var_table);
			let turf_var_buckets = if turf_var_table == 0 {
				0
			} else {
				(read::<u32>(self.cell_hash_bucket_mask)).wrapping_add(1) as usize
			};
			ScanTables {
				atom_b: TableSlice {
					ptr: read::<usize>(self.atom_b_table_ptr),
					count: read::<u32>(self.atom_b_table_count) as usize,
				},
				atom_a: TableSlice {
					ptr: read::<usize>(self.atom_a_table_ptr),
					count: read::<u32>(self.atom_a_table_count) as usize,
				},
				area: TableSlice {
					ptr: read::<usize>(self.area_table_ptr),
					count: read::<u32>(self.area_table_count) as usize,
				},
				datum: TableSlice {
					ptr: read::<usize>(self.datum_table_ptr),
					count: read::<u32>(self.datum_table_count) as usize,
				},
				image: TableSlice {
					ptr: read::<usize>(self.image_table_ptr),
					count: read::<u32>(self.image_table_count) as usize,
				},
				list: TableSlice {
					ptr: read::<usize>(self.list_table_ptr),
					count: read::<u32>(self.list_table_count) as usize,
				},
				alist: TableSlice {
					ptr: read::<usize>(self.alist_table_ptr),
					count: read::<u32>(self.alist_table_count) as usize,
				},
				move_cache: TableSlice {
					ptr: read::<usize>(self.move_cache_table_ptr),
					count: read::<u32>(self.move_cache_table_count) as usize,
				},
				filter_handle: TableSlice {
					ptr: read::<usize>(self.filter_handle_table_ptr),
					count: read::<u32>(self.filter_handle_table_count) as usize,
				},
				turf_var_table,
				turf_var_buckets,
			}
		}
	}
}

struct PendingCheck {
	initial_rc: u32,
	target: ScanTarget,
	initial_queue_a: usize,
	our_decrement: u32,
	predicted_queue_a_pushes: usize,
	writable_slots: Vec<usize>,
}

pub(super) static GLOBALS: OnceLock<Globals> = OnceLock::new();
static POOL: OnceLock<ScanPool> = OnceLock::new();
static HITS_SCRATCH: GameThreadCell<Vec<(u32, Hit)>> = GameThreadCell::new(Vec::new());
static CHECK_STATE: GameThreadCell<Option<PendingCheck>> = GameThreadCell::new(None);
static MISMATCH_LOG: MismatchLog = MismatchLog::new("scan_mem");

pub(super) static MODE_TAG: AtomicUsize = AtomicUsize::new(0);
pub(super) static INSTALLED: AtomicUsize = AtomicUsize::new(0);
pub(super) static THREADS_CONFIGURED: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicU64 = AtomicU64::new(0);
static EARLY_EXITS: AtomicU64 = AtomicU64::new(0);
static FULL_SCANS: AtomicU64 = AtomicU64::new(0);
static FALLBACKS: AtomicU64 = AtomicU64::new(0);
static PART2_US: AtomicU64 = AtomicU64::new(0);
static CHECK_OK: AtomicU64 = AtomicU64::new(0);
static CHECK_MISMATCHES: AtomicU64 = AtomicU64::new(0);

#[inline]
fn add_us(start: Instant) {
	let elapsed = start.elapsed().as_micros() as u64;
	PART2_US.store(PART2_US.load(Relaxed).wrapping_add(elapsed), Relaxed);
}

#[inline]
fn get_pool(g: &Globals) -> &'static ScanPool {
	POOL.get_or_init(|| ScanPool::new(g.threads))
}

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	let threads = POOL
		.get()
		.map_or_else(|| THREADS_CONFIGURED.load(Relaxed), ScanPool::total_threads);
	format!(
		"scan_mem_mode={mode_name} scan_mem_installed={} scan_mem_threads={threads} \
		 scan_mem_calls={} scan_mem_early_exits={} scan_mem_full_scans={} scan_mem_fallbacks={} \
		 scan_mem_part2_us={} scan_mem_check_ok={} scan_mem_check_mismatches={}",
		INSTALLED.load(Relaxed),
		CALLS.load(Relaxed),
		EARLY_EXITS.load(Relaxed),
		FULL_SCANS.load(Relaxed),
		FALLBACKS.load(Relaxed),
		PART2_US.load(Relaxed),
		CHECK_OK.load(Relaxed),
		CHECK_MISMATCHES.load(Relaxed),
	)
}

/// Entrypoint called by the `Mode::On` mid-function stub at
/// `scan_mem_part2_site + 0x13` when `flags == 8`.
///
/// Returns `1` when Part 2 was executed here (caller tears down `scan_mem`'s
/// frame and returns to `erase_ref`), or `0` to fall back to stock Part 2.
pub(super) unsafe extern "C" fn part2_on_entry() -> u32 {
	if !byond::on_game_thread() {
		bump(&FALLBACKS);
		return 0;
	}
	let g = GLOBALS.get().expect("scan_mem globals initialized");
	bump(&CALLS);

	let initial_rc = unsafe { read::<u32>(g.erasure_current_refcount) };
	if initial_rc == 0 {
		bump(&EARLY_EXITS);
		return 1;
	}

	let start = Instant::now();
	let target = ScanTarget {
		tag: unsafe { read::<u8>(g.erasure_current_value) },
		data: unsafe { read::<u32>(g.erasure_current_value + 4) },
		tag_class: unsafe { read::<[u8; 256]>(g.value_tag_base_kind) },
	};
	let tables = unsafe { g.snapshot_tables() };
	let ops = g.apply_ops();
	let pool = get_pool(g);
	// SAFETY: game thread only, non-reentrant.
	let hits = unsafe { HITS_SCRATCH.get_mut() };
	let mut remaining_rc = initial_rc;

	// Wave 1: Stages 1-5 (`atom_b`, `atom_a`, `area`, `datum`, `image`).
	hits.clear();
	unsafe {
		pool.scan_wave1(
			&tables,
			ChunkConfig::PRODUCTION,
			&target,
			remaining_rc as usize,
			hits,
		);
		apply_hits(&ops, hits, &mut remaining_rc, &target);
	}
	if remaining_rc == 0 {
		unsafe { write::<u32>(g.erasure_current_refcount, 0) };
		bump(&EARLY_EXITS);
		add_us(start);
		return 1;
	}

	// Wave 2: Stages 6-7 (`list_table`, `alist_table`).
	hits.clear();
	unsafe {
		pool.scan_wave2(
			&tables,
			ChunkConfig::PRODUCTION,
			&target,
			remaining_rc as usize,
			hits,
		);
		apply_hits(&ops, hits, &mut remaining_rc, &target);
	}
	if remaining_rc == 0 {
		unsafe { write::<u32>(g.erasure_current_refcount, 0) };
		bump(&EARLY_EXITS);
		add_us(start);
		return 1;
	}

	// Stages 8-10: tiny game-thread structures (re-reading `queue_a` after
	// Wave 2's detached assoc nodes were prepended).
	hits.clear();
	unsafe {
		let qa = read::<usize>(g.pending_destructor_queue_a);
		let qb = read::<usize>(g.pending_destructor_queue_b);
		scan_inline_stages(&tables, qa, qb, &target, hits);
		apply_hits(&ops, hits, &mut remaining_rc, &target);
	}
	if remaining_rc == 0 {
		unsafe { write::<u32>(g.erasure_current_refcount, 0) };
		bump(&EARLY_EXITS);
		add_us(start);
		return 1;
	}

	// Wave 3: Stage 11 (`turf_var_table`).
	hits.clear();
	let wave3_early = unsafe {
		let early = pool.scan_wave3(
			&tables,
			ChunkConfig::PRODUCTION,
			&target,
			remaining_rc as usize,
			hits,
		);
		apply_hits(&ops, hits, &mut remaining_rc, &target);
		early
	};

	unsafe { write::<u32>(g.erasure_current_refcount, remaining_rc) };
	if remaining_rc == 0 && wave3_early {
		bump(&EARLY_EXITS);
	} else {
		bump(&FULL_SCANS);
	}
	add_us(start);
	1
}

/// Runs a complete read-only scan of all 11 Part 2 stages (no early exit) into
/// `hits`.
unsafe fn scan_all_part2_readonly(
	g: &Globals,
	pool: &ScanPool,
	tables: &ScanTables,
	target: &ScanTarget,
	hits: &mut Vec<(u32, Hit)>,
) {
	hits.clear();
	unsafe {
		pool.scan_wave1(tables, ChunkConfig::PRODUCTION, target, usize::MAX, hits);
		pool.scan_wave2(tables, ChunkConfig::PRODUCTION, target, usize::MAX, hits);
		let qa = read::<usize>(g.pending_destructor_queue_a);
		let qb = read::<usize>(g.pending_destructor_queue_b);
		scan_inline_stages(tables, qa, qb, target, hits);
		pool.scan_wave3(tables, ChunkConfig::PRODUCTION, target, usize::MAX, hits);
	}
}

/// Entrypoint called by the `Mode::Check` stub at `scan_mem_part2_site + 0x13`
/// when `flags == 8`. Runs our full read-only parallel scan, biases
/// `erasure_current_refcount` so stock Part 2 scans everything without
/// throwing, and lets stock Part 2 run.
pub(super) unsafe extern "C" fn part2_check_entry() {
	if !byond::on_game_thread() {
		bump(&FALLBACKS);
		return;
	}
	let g = GLOBALS.get().expect("scan_mem globals initialized");
	bump(&CALLS);

	let initial_rc = unsafe { read::<u32>(g.erasure_current_refcount) };
	if initial_rc == 0 {
		return;
	}

	let start = Instant::now();
	let target = ScanTarget {
		tag: unsafe { read::<u8>(g.erasure_current_value) },
		data: unsafe { read::<u32>(g.erasure_current_value + 4) },
		tag_class: unsafe { read::<[u8; 256]>(g.value_tag_base_kind) },
	};
	let initial_queue_a = unsafe { read::<usize>(g.pending_destructor_queue_a) };
	let tables = unsafe { g.snapshot_tables() };
	let pool = get_pool(g);

	// SAFETY: game thread only, non-reentrant.
	let hits = unsafe { HITS_SCRATCH.get_mut() };
	unsafe {
		scan_all_part2_readonly(g, pool, &tables, &target, hits);
	}
	add_us(start);

	// Summarize predictions before stock mutates anything.
	let mut our_decrement = 0u32;
	let mut lists_with_vec_hits: Vec<usize> = Vec::new();
	let mut predicted_list_nodes: Vec<usize> = Vec::new();
	let mut predicted_queue_a_pushes = 0usize;

	for &(_, hit) in hits.iter() {
		our_decrement = our_decrement.wrapping_add(hit.decrement_count());
		match hit {
			Hit::ListVector { list_ptr, slot } => {
				if !lists_with_vec_hits.contains(&list_ptr) {
					lists_with_vec_hits.push(list_ptr);
				}
				let assoc_root = unsafe { read::<usize>(list_ptr + 4) };
				if assoc_root != 0 {
					let orig = unsafe { read::<RawValue>(slot) };
					let node = unsafe { (g.assoc_tree_find)(assoc_root, orig.tag_word, orig.data) };
					if node != 0 && !predicted_list_nodes.contains(&node) {
						predicted_list_nodes.push(node);
					}
				}
			}
			Hit::AlistFull { key_hits, .. } => {
				predicted_queue_a_pushes += key_hits as usize;
			}
			Hit::ValueSlot(_) | Hit::ListAssocValue { .. } | Hit::ImageListId => {}
		}
	}
	predicted_queue_a_pushes += predicted_list_nodes.len();

	let mut writable_slots = Vec::with_capacity(hits.len());
	for &(_, hit) in hits.iter() {
		match hit {
			Hit::ValueSlot(slot) | Hit::ListVector { slot, .. } => writable_slots.push(slot),
			Hit::ListAssocValue { slot, list_ptr } => {
				// Skip asserting the raw address stayed zero when the same
				// list also detaches an assoc key (RB-tree 2-child swap can
				// move a surviving entry's value into that node).
				if !lists_with_vec_hits.contains(&list_ptr) {
					writable_slots.push(slot);
				}
			}
			Hit::ImageListId | Hit::AlistFull { .. } => {}
		}
	}

	// SAFETY: game thread only.
	let state = unsafe { CHECK_STATE.get_mut() };
	*state = Some(PendingCheck {
		initial_rc,
		target,
		initial_queue_a,
		our_decrement,
		predicted_queue_a_pushes,
		writable_slots,
	});
	unsafe {
		write::<u32>(
			g.erasure_current_refcount,
			initial_rc.wrapping_add(CHECK_BIAS),
		);
	}
}

/// Replaces `scan_mem`'s tail-jump to `sub_2E7660` (`turf_var_table`) in
/// `Mode::Check`, comparing our pre-recorded scan against stock Part 2 right
/// after `sub_2E7660` finishes.
pub(super) unsafe extern "C" fn check_tail_trampoline(flags: u32) -> u32 {
	let g = GLOBALS.get().expect("scan_mem globals initialized");
	// SAFETY: `stock_turf_var_scan` verified via `rel32_target` at install.
	let ret = unsafe { (g.stock_turf_var_scan)(flags) };
	if (flags as u8) == 8 && byond::on_game_thread() {
		unsafe { part2_check_finish(g) };
	}
	ret
}

unsafe fn part2_check_finish(g: &Globals) {
	// SAFETY: game thread only.
	let Some(pending) = (unsafe { CHECK_STATE.get_mut().take() }) else {
		return;
	};

	let biased_rc = unsafe { read::<u32>(g.erasure_current_refcount) };
	let stock_decrement = pending
		.initial_rc
		.wrapping_add(CHECK_BIAS)
		.wrapping_sub(biased_rc);
	let restored_rc = pending.initial_rc.saturating_sub(stock_decrement);
	unsafe { write::<u32>(g.erasure_current_refcount, restored_rc) };

	if restored_rc == 0 {
		bump(&EARLY_EXITS);
	} else {
		bump(&FULL_SCANS);
	}

	let mut failure: Option<String> = None;

	if pending.our_decrement != stock_decrement {
		failure = Some(format!(
			"decrement mismatch for ({:#04x}, {}): ours={} stock={} initial_rc={}",
			pending.target.tag,
			pending.target.data,
			pending.our_decrement,
			stock_decrement,
			pending.initial_rc
		));
	}

	if failure.is_none() {
		for &slot in &pending.writable_slots {
			let after = unsafe { read::<RawValue>(slot) };
			if !after.is_zero() {
				failure = Some(format!(
					"false positive at {slot:#x} for ({:#04x}, {}): stock left ({:#04x}, {})",
					pending.target.tag,
					pending.target.data,
					after.tag(),
					after.data
				));
				break;
			}
		}
	}

	if failure.is_none() {
		let mut actual_pushes = 0usize;
		let mut cur = unsafe { read::<usize>(g.pending_destructor_queue_a) };
		let mut reached_initial = false;
		let mut nonzero_key = None;
		for _ in 0..MAX_QUEUE_WALK {
			if cur == pending.initial_queue_a {
				reached_initial = true;
				break;
			}
			if cur == 0 {
				break;
			}
			let key = unsafe { read::<RawValue>(cur) };
			if !key.is_zero() && nonzero_key.is_none() {
				nonzero_key = Some((cur, key));
			}
			actual_pushes += 1;
			cur = unsafe { read::<usize>(cur + 0x10) };
		}
		if !reached_initial {
			failure = Some(format!(
				"pending_destructor_queue_a did not reach pre-scan head {:#x} after \
				 {actual_pushes} nodes",
				pending.initial_queue_a
			));
		} else if let Some((node, key)) = nonzero_key {
			failure = Some(format!(
				"detached queue_a node {node:#x} kept non-zero key ({:#04x}, {})",
				key.tag(),
				key.data
			));
		} else if actual_pushes != pending.predicted_queue_a_pushes {
			failure = Some(format!(
				"queue_a detach count mismatch for ({:#04x}, {}): predicted={} actual={}",
				pending.target.tag,
				pending.target.data,
				pending.predicted_queue_a_pushes,
				actual_pushes
			));
		}
	}

	if failure.is_none() {
		let tables = unsafe { g.snapshot_tables() };
		let pool = get_pool(g);
		// SAFETY: game thread only.
		let rescan = unsafe { HITS_SCRATCH.get_mut() };
		unsafe {
			scan_all_part2_readonly(g, pool, &tables, &pending.target, rescan);
		}
		// `ImageListId` hits are read-only stack-copy checks in stock
		// `sub_2FAEC0` and stay untouched in `image+52`.
		let surviving: Vec<Hit> = rescan
			.iter()
			.map(|&(_, h)| h)
			.filter(|h| !matches!(h, Hit::ImageListId))
			.collect();
		if !surviving.is_empty() {
			failure = Some(format!(
				"false negative for ({:#04x}, {}): {} surviving hits after stock (first: {:?})",
				pending.target.tag,
				pending.target.data,
				surviving.len(),
				surviving[0]
			));
		}
	}

	if let Some(msg) = failure {
		bump(&CHECK_MISMATCHES);
		MISMATCH_LOG.log_once(|| msg);
	} else {
		bump(&CHECK_OK);
	}
}
