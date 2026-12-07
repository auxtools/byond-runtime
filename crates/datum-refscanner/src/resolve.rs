//! This crate's output rows, built on `byond_heap`'s live lookups.
//!
//! `resolve_string` / `resolve_typepath` moved to `byond_heap::resolve` - they
//! read BYOND and every consumer needs them. What stays here is how
//! `datum_refscanner` *labels* what it found, which is a contract with
//! `refscanner.dm` rather than a fact about the heap.

use byond_heap::resolve::{resolve_string, resolve_typepath};
use serde::Serialize;

use crate::{
	hook::StoredResults,
	scanner::{
		ALIST_KEY_SLOT, CLIENT_SLOT_A, CLIENT_SLOT_B, CLIENT_SLOT_IMAGES, CLIENT_SLOT_MOB,
		CLIENT_SLOT_SCREEN, CLIENT_SLOT_WORLD, HolderKind, ListOwnerSlot, ListSlot, ProcField,
		VIS_CONTENTS_SLOT, VIS_LOCS_SLOT,
	},
};

fn client_slot_label(var_name_id: u32) -> Option<&'static str> {
	match var_name_id {
		CLIENT_SLOT_MOB => Some("mob"),
		CLIENT_SLOT_A => Some("slot_a"),
		CLIENT_SLOT_B => Some("slot_b"),
		CLIENT_SLOT_WORLD => Some("world"),
		CLIENT_SLOT_SCREEN => Some("screen"),
		CLIENT_SLOT_IMAGES => Some("images"),
		_ => None,
	}
}

/// The `vis_*` sentinels, which - unlike the client ones - hang off kinds that
/// also have real var names, so this is keyed on the value alone. Safe for the
/// same reason: a real string id is bounded by `strings_len()`.
fn vis_field_label(var_name_id: u32) -> Option<&'static str> {
	match var_name_id {
		VIS_CONTENTS_SLOT => Some("vis_contents"),
		VIS_LOCS_SLOT => Some("vis_locs"),
		_ => None,
	}
}

/// Resolves a var name for a finding/list_owner into something readable.
/// Client fixed-slot findings carry a sentinel var_name_id (see
/// scanner::CLIENT_SLOT_*) instead of a real string-table id - special-cased
/// here rather than falling through to the `?{id}` fallback. Alist findings
/// carry no name at all, and get the empty string for the same reason.
pub(crate) fn resolve_finding_var_name(
	resolve_string: &impl Fn(u32) -> Option<String>,
	holder_kind: HolderKind,
	holder_id: u32,
	var_name_id: u32,
) -> String {
	if holder_kind == HolderKind::Client
		&& let Some(label) = client_slot_label(var_name_id)
	{
		return label.to_string();
	}
	if let Some(label) = vis_field_label(var_name_id) {
		return label.to_string();
	}
	// An alist entry is keyed, not named, so there is nothing to put after the
	// dot. Empty reads as false to DM's `if(var_name)`, so
	// `_refscanner_fmt_holder` prints a bare `alist #7` rather than trailing
	// the `?{id}` fallback.
	if holder_kind == HolderKind::Alist && var_name_id == u32::MAX {
		return String::new();
	}
	let fallback = if holder_kind == HolderKind::GlobalVar && var_name_id == u32::MAX {
		format!("?global_slot_{holder_id}")
	} else {
		format!("?{var_name_id}")
	};
	let name = resolve_string(var_name_id).unwrap_or(fallback);
	if holder_kind == HolderKind::GlobalVar {
		format!("GLOB.{name}")
	} else {
		name
	}
}

/// One fully-resolved output row. Both `output::format_text` and
/// `output::format_json` consume the same `Vec<ResolvedRow>` - resolution
/// happens exactly once here, so the two formatters can't drift the way the
/// old duplicated iteration did.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum ResolvedRow {
	Finding {
		holder_kind: HolderKind,
		holder_id: u32,
		#[serde(skip_serializing_if = "Option::is_none")]
		typepath: Option<String>,
		var_name: String,
	},
	ListVector {
		holder_kind: &'static str,
		list_id: u32,
		index: u32,
		length: u32,
		ref_count: u32,
	},
	ListAssocValue {
		holder_kind: &'static str,
		list_id: u32,
		length: u32,
		ref_count: u32,
	},
	ListKey {
		holder_kind: &'static str,
		list_id: u32,
		length: u32,
		ref_count: u32,
		/// How many `element #N` rows for this list this row stands in for. 1
		/// in the ordinary case; more when the victim occupies several vector
		/// slots behind one tree node. `refscanner.dm` only mentions it above
		/// 1.
		folded_vector_rows: u32,
	},
	AlistKey {
		holder_kind: &'static str,
		alist_id: u32,
	},
	ListOwnerVar {
		holder_kind: &'static str,
		owner_kind: HolderKind,
		holder_id: u32,
		#[serde(skip_serializing_if = "Option::is_none")]
		typepath: Option<String>,
		var_name: String,
		list_id: u32,
	},
	ListOwnerVector {
		holder_kind: &'static str,
		owner_kind: &'static str,
		holder_id: u32,
		index: u32,
		list_id: u32,
	},
	ListOwnerAssoc {
		holder_kind: &'static str,
		owner_kind: &'static str,
		holder_id: u32,
		slot: &'static str,
		#[serde(skip_serializing_if = "Option::is_none")]
		key: Option<String>,
		key_tag: u32,
		key_data: u32,
		list_id: u32,
	},
	SuspendedProc {
		holder_kind: &'static str,
		proc_id: u32,
		proc_name: String,
		filename: String,
		line: u32,
		field: ProcField,
		#[serde(skip_serializing_if = "Option::is_none")]
		index: Option<u32>,
	},
	/// A suspended proc slot holding a leaking list. Its own `holder_kind`
	/// rather than a `list_owner` with a new `owner_kind`, because the shim's
	/// `list_owner` branch routes through `_refscanner_fmt_holder`, which knows
	/// only about datum/atom/global holders.
	SuspendedProcListOwner {
		holder_kind: &'static str,
		proc_id: u32,
		proc_name: String,
		filename: String,
		line: u32,
		field: ProcField,
		#[serde(skip_serializing_if = "Option::is_none")]
		index: Option<u32>,
		list_id: u32,
	},
}

/// Resolves every entry in `results` into `ResolvedRow`s in one pass. Pure
/// aside from the injected resolvers, so it's directly unit-testable with
/// fake string/typepath tables - no need to stand up a live BYOND process.
pub fn resolve_all(
	results: &StoredResults,
	resolve_string: impl Fn(u32) -> Option<String>,
	resolve_typepath: impl Fn(u32) -> Option<String>,
) -> Vec<ResolvedRow> {
	let mut rows = Vec::with_capacity(
		results.findings.len()
			+ results.list_findings.len()
			+ results.list_owners.len()
			+ results.suspended_proc_findings.len()
			+ results.suspended_proc_list_owners.len(),
	);

	for f in &results.findings {
		// Before the name resolution below: an alist key has no name to
		// resolve, and needs telling apart from an alist *value* on the wire.
		if f.holder_kind == HolderKind::Alist && f.var_name_id == ALIST_KEY_SLOT {
			rows.push(ResolvedRow::AlistKey {
				holder_kind: "alist_key",
				alist_id: f.holder_id,
			});
			continue;
		}
		rows.push(ResolvedRow::Finding {
			holder_kind: f.holder_kind,
			holder_id: f.holder_id,
			typepath: resolve_typepath(f.type_id),
			var_name: resolve_finding_var_name(
				&resolve_string,
				f.holder_kind,
				f.holder_id,
				f.var_name_id,
			),
		});
	}

	for lf in &results.list_findings {
		match lf.slot {
			ListSlot::Vector(idx) => rows.push(ResolvedRow::ListVector {
				holder_kind: "list",
				list_id: lf.list_id,
				index: idx,
				length: lf.length,
				ref_count: lf.ref_count,
			}),
			ListSlot::Assoc => rows.push(ResolvedRow::ListAssocValue {
				holder_kind: "list_assoc_value",
				list_id: lf.list_id,
				length: lf.length,
				ref_count: lf.ref_count,
			}),
			ListSlot::Key(folded) => rows.push(ResolvedRow::ListKey {
				holder_kind: "list_key",
				list_id: lf.list_id,
				length: lf.length,
				ref_count: lf.ref_count,
				// The key's own vector slot is always one of the folded rows,
				// so report at least 1 - a 0 here would read as "the key is not
				// an element", which is the opposite of how a `/list` stores
				// it.
				folded_vector_rows: folded.max(1),
			}),
		}
	}

	for owner in &results.list_owners {
		match owner.slot {
			ListOwnerSlot::Var => rows.push(ResolvedRow::ListOwnerVar {
				holder_kind: "list_owner",
				owner_kind: owner.holder_kind,
				holder_id: owner.holder_id,
				typepath: resolve_typepath(owner.type_id),
				var_name: resolve_finding_var_name(
					&resolve_string,
					owner.holder_kind,
					owner.holder_id,
					owner.var_name_id,
				),
				list_id: owner.list_id,
			}),
			ListOwnerSlot::Vector(idx) => rows.push(ResolvedRow::ListOwnerVector {
				holder_kind: "list_owner",
				owner_kind: "list",
				holder_id: owner.holder_id,
				index: idx,
				list_id: owner.list_id,
			}),
			ListOwnerSlot::AssocValue { key_tag, key_data } => {
				let key = (key_tag == 0x06)
					.then(|| resolve_string(key_data))
					.flatten();
				rows.push(ResolvedRow::ListOwnerAssoc {
					holder_kind: "list_owner",
					owner_kind: "list",
					holder_id: owner.holder_id,
					slot: "assoc_value",
					key,
					key_tag,
					key_data,
					list_id: owner.list_id,
				});
			}
		}
	}

	for spf in &results.suspended_proc_findings {
		let proc_name =
			resolve_string(spf.proc_path_id).unwrap_or_else(|| format!("?proc_{}", spf.proc_id));
		let filename = resolve_string(spf.filename_id).unwrap_or_default();
		rows.push(ResolvedRow::SuspendedProc {
			holder_kind: "suspended_proc",
			proc_id: spf.proc_id,
			proc_name,
			filename,
			line: spf.line,
			field: spf.field,
			index: spf.field.is_indexed().then_some(spf.index),
		});
	}

	for owner in &results.suspended_proc_list_owners {
		let proc_name = resolve_string(owner.proc_path_id)
			.unwrap_or_else(|| format!("?proc_{}", owner.proc_id));
		let filename = resolve_string(owner.filename_id).unwrap_or_default();
		rows.push(ResolvedRow::SuspendedProcListOwner {
			holder_kind: "suspended_proc_list_owner",
			proc_id: owner.proc_id,
			proc_name,
			filename,
			line: owner.line,
			field: owner.field,
			index: owner.field.is_indexed().then_some(owner.index),
			list_id: owner.list_id,
		});
	}

	rows
}

/// Same as `resolve_all`, but resolves against the live BYOND string/typepath
/// tables via the crate's unsafe globals. This is the only unsafe entry point
/// - everything above it is pure and covered by unit tests with fake tables.
pub unsafe fn resolve_all_live(results: &StoredResults) -> Vec<ResolvedRow> {
	resolve_all(
		results,
		|id| unsafe { resolve_string(id) },
		|id| unsafe { resolve_typepath(id) },
	)
}

// Re-exported so `hook.rs`'s debug output (which resolves against the live
// tables directly, outside the ResolvedRow path) doesn't need two copies of
// var-name resolution logic.
pub(crate) fn resolve_finding_var_name_live(
	holder_kind: HolderKind,
	holder_id: u32,
	var_name_id: u32,
) -> String {
	resolve_finding_var_name(
		&|id| unsafe { resolve_string(id) },
		holder_kind,
		holder_id,
		var_name_id,
	)
}

#[cfg(test)]
mod tests {
	use super::{HolderKind, resolve_finding_var_name};

	// A string table that knows one name and nothing else - u32::MAX in
	// particular resolves to None, which is what drives the `?{id}` fallback.
	fn strings(id: u32) -> Option<String> {
		(id == 11).then(|| "reagent_list".to_string())
	}

	#[test]
	fn an_alist_finding_renders_with_no_var_name_suffix() {
		// Without the Alist arm this is "?4294967295", and refscanner.dm prints
		// `alist #7.?4294967295` because `if(var_name)` sees a non-empty
		// string.
		let name = resolve_finding_var_name(&strings, HolderKind::Alist, 7, u32::MAX);
		assert_eq!(name, "");
	}

	#[test]
	fn the_alist_arm_does_not_swallow_names_it_should_resolve() {
		// Guards against the early return being written too broadly - an alist
		// with a real id, and any other kind carrying u32::MAX, must be
		// untouched.
		assert_eq!(
			resolve_finding_var_name(&strings, HolderKind::Alist, 7, 11),
			"reagent_list"
		);
		assert_eq!(
			resolve_finding_var_name(&strings, HolderKind::Turf, 14732, 11),
			"reagent_list"
		);
		assert_eq!(
			resolve_finding_var_name(&strings, HolderKind::Datum, 7, u32::MAX),
			"?4294967295"
		);
	}
}
