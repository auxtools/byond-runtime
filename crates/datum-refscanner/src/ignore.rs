//! Hides holders the caller already knows about, so a report shows only what is
//! new.
//!
//! A rule names a holder (a type, a global, or a sleeping proc). Rows from a
//! matching holder are dropped, and so are the lists that only matching holders
//! keep alive. SSgarbage's queue is the one rule that is always on.

use crate::{
	resolve::resolve_finding_var_name,
	scanner::{Container, HolderKind, ProcField, ScanReport},
};
use byond_heap::{
	debug_line,
	resolve::{resolve_string, resolve_typepath},
};
use parking_lot::Mutex;
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IgnoreRule {
	/// A typepath and everything under it, optionally one var of it.
	Type { path: String, var: Option<String> },
	/// A whole `GLOB.name`, spelled the way the report prints it.
	Global(String),
	/// A sleeping or waiting proc, optionally one frame slot kind of it.
	Proc {
		path: String,
		field: Option<ProcField>,
	},
}

static USER_RULES: Mutex<Vec<IgnoreRule>> = Mutex::new(Vec::new());

/// Replaces the user's rules. A bad line leaves the old rules alone.
pub(crate) fn set_rules(text: &str) -> Result<(), String> {
	let rules = parse_rules(text)?;
	*USER_RULES.lock() = rules;
	Ok(())
}

fn parse_rules(text: &str) -> Result<Vec<IgnoreRule>, String> {
	let mut rules = Vec::new();
	for (index, line) in text.lines().enumerate() {
		let line = line.trim();
		if line.is_empty() {
			continue;
		}
		let rule = parse_line(line).map_err(|why| format!("line {}: {why}", index + 1))?;
		rules.push(rule);
	}
	Ok(rules)
}

fn parse_line(line: &str) -> Result<IgnoreRule, String> {
	if let Some(name) = line.strip_prefix("GLOB.") {
		if name.is_empty() {
			return Err("GLOB. needs a name after the dot".to_string());
		}
		return Ok(IgnoreRule::Global(line.to_string()));
	}
	if !line.starts_with('/') {
		return Err(format!(
			"{line:?} is not a typepath, a proc path or GLOB.name"
		));
	}
	let (path, tail) = match line.split_once('.') {
		Some((path, "")) => {
			return Err(format!("nothing after the dot in {path:?}"));
		}
		Some((path, tail)) => (path, Some(tail)),
		None => (line, None),
	};
	let is_proc = path.split('/').any(|part| part == "proc" || part == "verb");
	if !is_proc {
		return Ok(IgnoreRule::Type {
			path: path.to_string(),
			var: tail.map(str::to_string),
		});
	}
	let field = match tail {
		None => None,
		Some(tail) => Some(
			parse_proc_field(tail).ok_or_else(|| format!("{tail:?} is not a proc frame field"))?,
		),
	};
	Ok(IgnoreRule::Proc {
		path: path.to_string(),
		field,
	})
}

fn parse_proc_field(text: &str) -> Option<ProcField> {
	// the same spellings as `ProcField::as_str`, which is what the report
	// prints
	[
		ProcField::Src,
		ProcField::Usr,
		ProcField::Dot,
		ProcField::Local,
		ProcField::Arg,
		ProcField::Loop,
		ProcField::OuterLoop,
		ProcField::Stack,
		ProcField::Cache,
		ProcField::CacheKey,
		ProcField::WaitValue,
		ProcField::WaitOwner,
	]
	.into_iter()
	.find(|field| field.as_str() == text)
}

/// Drops everything the always-on rule and the user's rules ignore. Returns how
/// many rows the user's rules took out; the always-on rule's rows are not
/// counted, since every scan has them and the count is meant to mean "you asked
/// for this".
///
/// # Safety
///
/// Reads BYOND's string and typepath tables: symbols resolved, game thread.
pub(crate) unsafe fn apply(report: &mut ScanReport) -> usize {
	let hidden = apply_with(
		report,
		&USER_RULES.lock(),
		&|id| unsafe { resolve_typepath(id) },
		&|id| unsafe { resolve_string(id) },
	);
	if hidden != 0 {
		debug_line!("ignore rules hid {hidden} row(s)");
	}
	hidden
}

fn apply_with(
	report: &mut ScanReport,
	user_rules: &[IgnoreRule],
	typepath: &impl Fn(u32) -> Option<String>,
	string: &impl Fn(u32) -> Option<String>,
) -> usize {
	filter_with(report, &ssgarbage_rules(), typepath, string);
	filter_with(report, user_rules, typepath, string)
}

fn ssgarbage_rules() -> [IgnoreRule; 1] {
	[IgnoreRule::Type {
		path: "/datum/controller/subsystem/garbage".to_string(),
		var: None,
	}]
}

fn row_count(report: &ScanReport) -> usize {
	report.findings.len()
		+ report.list_findings.len()
		+ report.list_owners.len()
		+ report.suspended_proc_findings.len()
		+ report.suspended_proc_list_owners.len()
}

/// Returns how many rows it removed.
fn filter_with(
	report: &mut ScanReport,
	rules: &[IgnoreRule],
	typepath: &impl Fn(u32) -> Option<String>,
	string: &impl Fn(u32) -> Option<String>,
) -> usize {
	let before = row_count(report);
	let mut matcher = Matcher {
		rules,
		typepath,
		string,
		typepath_cache: FxHashMap::default(),
	};
	report
		.findings
		.retain(|f| !matcher.holder_ignored(f.holder_kind, f.holder_id, f.type_id, f.var_name_id));
	report
		.suspended_proc_findings
		.retain(|f| !matcher.proc_ignored(f.proc_id, f.proc_path_id, f.field));
	matcher.drop_ignored_chains(report);
	before - row_count(report)
}

struct Matcher<'a, T, S> {
	rules: &'a [IgnoreRule],
	typepath: &'a T,
	string: &'a S,
	// the same type shows up on many rows
	typepath_cache: FxHashMap<u32, Option<String>>,
}

impl<T: Fn(u32) -> Option<String>, S: Fn(u32) -> Option<String>> Matcher<'_, T, S> {
	fn holder_ignored(
		&mut self,
		kind: HolderKind,
		id: u32,
		type_id: u32,
		var_name_id: u32,
	) -> bool {
		let rules = self.rules;
		rules.iter().any(|rule| match rule {
			IgnoreRule::Type { path, var } => {
				self.type_is_under(path, type_id)
					&& var
						.as_ref()
						.is_none_or(|var| *var == self.var_name(kind, id, var_name_id))
			}
			IgnoreRule::Global(name) => {
				kind == HolderKind::GlobalVar && *name == self.var_name(kind, id, var_name_id)
			}
			IgnoreRule::Proc { .. } => false,
		})
	}

	fn proc_ignored(&self, proc_id: u32, proc_path_id: u32, field: ProcField) -> bool {
		// same fallback `resolve.rs` prints for a proc it cannot name
		let name = (self.string)(proc_path_id).unwrap_or_else(|| format!("?proc_{proc_id}"));
		self.rules.iter().any(|rule| match rule {
			IgnoreRule::Proc {
				path,
				field: wanted,
			} => *path == name && wanted.is_none_or(|wanted| wanted == field),
			IgnoreRule::Type { .. } | IgnoreRule::Global(_) => false,
		})
	}

	fn type_is_under(&mut self, path: &str, type_id: u32) -> bool {
		// turfs, globals and alists carry no type
		if type_id == u32::MAX {
			return false;
		}
		let typepath = self
			.typepath_cache
			.entry(type_id)
			.or_insert_with(|| (self.typepath)(type_id));
		typepath.as_deref().is_some_and(|typepath| {
			typepath == path
				|| typepath
					.strip_prefix(path)
					.is_some_and(|rest| rest.starts_with('/'))
		})
	}

	fn var_name(&self, kind: HolderKind, id: u32, var_name_id: u32) -> String {
		resolve_finding_var_name(self.string, kind, id, var_name_id)
	}

	/// Drops the lists and alists, and the rows about them, that only ignored
	/// holders keep alive.
	///
	/// "Keep alive" follows the owner chain down through containers. A
	/// container is hidden when an ignored holder reaches it and no other
	/// holder does: ignored `GLOB.x` and a live sleeping proc both holding list
	/// A, with A holding list L, keeps L, because the proc really reaches it. A
	/// container nothing in the report reaches (one the running call chain
	/// holds, say) is never hidden.
	fn drop_ignored_chains(&mut self, report: &mut ScanReport) {
		let mut ignored_roots: Vec<Container> = Vec::new();
		let mut live_roots: Vec<Container> = Vec::new();
		let mut inside: FxHashMap<Container, Vec<Container>> = FxHashMap::default();
		for owner in &report.list_owners {
			match Container::from_holder(owner.holder_kind, owner.holder_id) {
				Some(parent) => inside.entry(parent).or_default().push(owner.held),
				None if self.holder_ignored(
					owner.holder_kind,
					owner.holder_id,
					owner.type_id,
					owner.var_name_id,
				) =>
				{
					ignored_roots.push(owner.held);
				}
				None => live_roots.push(owner.held),
			}
		}
		// Sleeping procs have their own owner rows. One that is not ignored is
		// a real owner of its container.
		for owner in &report.suspended_proc_list_owners {
			if self.proc_ignored(owner.proc_id, owner.proc_path_id, owner.field) {
				ignored_roots.push(owner.held);
			} else {
				live_roots.push(owner.held);
			}
		}
		if ignored_roots.is_empty() {
			return;
		}

		let live = reachable(live_roots, &inside);
		let hidden: FxHashSet<Container> = reachable(ignored_roots, &inside)
			.into_iter()
			.filter(|container| !live.contains(container))
			.collect();

		report.list_owners.retain(|owner| {
			match Container::from_holder(owner.holder_kind, owner.holder_id) {
				Some(parent) => !hidden.contains(&parent),
				None => !self.holder_ignored(
					owner.holder_kind,
					owner.holder_id,
					owner.type_id,
					owner.var_name_id,
				),
			}
		});
		report
			.list_findings
			.retain(|finding| !hidden.contains(&finding.container));
		report
			.suspended_proc_list_owners
			.retain(|owner| !self.proc_ignored(owner.proc_id, owner.proc_path_id, owner.field));
	}
}

/// `roots` and every container inside them, at any depth.
fn reachable(
	roots: Vec<Container>,
	inside: &FxHashMap<Container, Vec<Container>>,
) -> FxHashSet<Container> {
	let mut seen: FxHashSet<Container> = roots.iter().copied().collect();
	let mut frontier = roots;
	while let Some(container) = frontier.pop() {
		for &inner in inside.get(&container).into_iter().flatten() {
			if seen.insert(inner) {
				frontier.push(inner);
			}
		}
	}
	seen
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::scanner::{
		Finding, ListFinding, ListOwner, ListOwnerSlot, ListSlot, SuspendedProcFinding,
		SuspendedProcListOwner,
	};

	const GARBAGE: u32 = 100;
	const REAGENTS: u32 = 200;
	const FOO_BAR: u32 = 300;
	const FOOBAR: u32 = 301;

	fn typepaths(type_id: u32) -> Option<String> {
		let path = match type_id {
			GARBAGE => "/datum/controller/subsystem/garbage",
			REAGENTS => "/datum/reagents",
			FOO_BAR => "/datum/foo/bar",
			FOOBAR => "/datum/foobar",
			_ => return None,
		};
		Some(path.to_string())
	}

	fn strings(id: u32) -> Option<String> {
		let text = match id {
			5 => "held",
			6 => "other",
			40 => "/proc/eepy",
			_ => return None,
		};
		Some(text.to_string())
	}

	fn rules(text: &str) -> Vec<IgnoreRule> {
		parse_rules(text).unwrap()
	}

	fn datum_owner(type_id: u32, list_id: u32) -> ListOwner {
		ListOwner {
			holder_kind: HolderKind::Datum,
			holder_id: 1,
			var_name_id: u32::MAX,
			type_id,
			held: Container::List(list_id),
			slot: ListOwnerSlot::Var,
		}
	}

	/// `parent` holds `held` as an element or an assoc value.
	fn container_owner(parent: Container, held: Container) -> ListOwner {
		let (holder_kind, holder_id) = parent.holder();
		ListOwner {
			holder_kind,
			holder_id,
			var_name_id: u32::MAX,
			type_id: u32::MAX,
			held,
			slot: ListOwnerSlot::Vector(0),
		}
	}

	fn list_owner(holder_id: u32, list_id: u32) -> ListOwner {
		container_owner(Container::List(holder_id), Container::List(list_id))
	}

	fn list_finding(list_id: u32) -> ListFinding {
		ListFinding {
			container: Container::List(list_id),
			slot: ListSlot::Vector(0),
			length: 1,
			ref_count: 1,
		}
	}

	fn proc_owner(list_id: u32, path_id: u32) -> SuspendedProcListOwner {
		SuspendedProcListOwner {
			proc_id: 3,
			proc_path_id: path_id,
			filename_id: 41,
			line: 12,
			field: ProcField::Local,
			index: 0,
			held: Container::List(list_id),
		}
	}

	fn surviving(report: &ScanReport) -> Vec<Container> {
		report.list_findings.iter().map(|f| f.container).collect()
	}

	fn datum_finding(type_id: u32, var_name_id: u32) -> Finding {
		Finding {
			holder_kind: HolderKind::Datum,
			holder_id: 1,
			var_name_id,
			type_id,
		}
	}

	fn proc_finding(field: ProcField) -> SuspendedProcFinding {
		SuspendedProcFinding {
			proc_id: 3,
			proc_path_id: 40,
			filename_id: 41,
			line: 12,
			field,
			index: 0,
		}
	}

	fn filter_garbage(report: &mut ScanReport) -> usize {
		filter_with(report, &ssgarbage_rules(), &typepaths, &strings)
	}

	#[test]
	fn every_rule_form_parses_and_blank_lines_are_skipped() {
		let parsed =
			rules("/datum/foo\n\n  /datum/foo.held \nGLOB.cache\n/proc/eepy\n/proc/eepy.arg\n");
		assert_eq!(parsed, vec![
			IgnoreRule::Type {
				path: "/datum/foo".into(),
				var: None,
			},
			IgnoreRule::Type {
				path: "/datum/foo".into(),
				var: Some("held".into()),
			},
			IgnoreRule::Global("GLOB.cache".into()),
			IgnoreRule::Proc {
				path: "/proc/eepy".into(),
				field: None,
			},
			IgnoreRule::Proc {
				path: "/proc/eepy".into(),
				field: Some(ProcField::Arg),
			},
		]);
	}

	#[test]
	fn a_bad_line_is_named_and_rejects_the_whole_list() {
		let err = parse_rules("/datum/foo\nnot a rule\n").unwrap_err();
		assert!(err.starts_with("line 2:"), "got {err}");
		assert!(parse_rules("GLOB.").is_err());
		assert!(parse_rules("/datum/foo.").is_err());
		assert!(parse_rules("/proc/eepy.nonsense").is_err());
	}

	#[test]
	fn a_type_rule_covers_subtypes_but_not_a_longer_name() {
		let mut report = ScanReport::default();
		report.findings.push(datum_finding(FOO_BAR, 5));
		report.findings.push(datum_finding(FOOBAR, 5));

		let hidden = filter_with(&mut report, &rules("/datum/foo"), &typepaths, &strings);

		assert_eq!(hidden, 1);
		assert_eq!(report.findings.len(), 1);
		assert_eq!(report.findings[0].type_id, FOOBAR);
	}

	#[test]
	fn a_type_var_rule_drops_only_that_var() {
		let mut report = ScanReport::default();
		report.findings.push(datum_finding(FOO_BAR, 5));
		report.findings.push(datum_finding(FOO_BAR, 6));

		filter_with(&mut report, &rules("/datum/foo.held"), &typepaths, &strings);

		assert_eq!(report.findings.len(), 1);
		assert_eq!(report.findings[0].var_name_id, 6);
	}

	#[test]
	fn a_global_rule_drops_that_global() {
		let mut report = ScanReport::default();
		for var_name_id in [5, 6] {
			report.findings.push(Finding {
				holder_kind: HolderKind::GlobalVar,
				holder_id: 9,
				var_name_id,
				type_id: u32::MAX,
			});
		}

		filter_with(&mut report, &rules("GLOB.held"), &typepaths, &strings);

		assert_eq!(report.findings.len(), 1);
		assert_eq!(report.findings[0].var_name_id, 6);
	}

	#[test]
	fn a_list_a_user_ignored_datum_shares_with_a_real_owner_keeps_its_finding() {
		let mut report = ScanReport::default();
		report.list_owners.push(datum_owner(FOO_BAR, 10));
		report.list_owners.push(datum_owner(REAGENTS, 10));
		report.list_findings.push(list_finding(10));

		let hidden = filter_with(&mut report, &rules("/datum/foo"), &typepaths, &strings);

		assert_eq!(
			report.list_findings.len(),
			1,
			"the reagents datum still holds it"
		);
		assert_eq!(report.list_owners.len(), 1);
		assert_eq!(report.list_owners[0].type_id, REAGENTS);
		assert_eq!(hidden, 1);
	}

	#[test]
	fn the_count_leaves_out_what_ssgarbage_would_have_hidden_anyway() {
		let mut report = ScanReport::default();
		report.list_owners.push(datum_owner(GARBAGE, 10));
		report.list_owners.push(datum_owner(FOO_BAR, 10));
		report.list_findings.push(list_finding(10));

		let hidden = apply_with(&mut report, &rules("/datum/foo"), &typepaths, &strings);

		assert_eq!(row_count(&report), 0);
		assert_eq!(hidden, 2, "the user's owner row and the list finding");
	}

	#[test]
	fn a_list_only_an_ignored_sleeping_proc_holds_is_dropped() {
		let mut report = ScanReport::default();
		report.suspended_proc_list_owners.push(proc_owner(10, 40));
		report.list_findings.push(list_finding(10));

		let hidden = filter_with(&mut report, &rules("/proc/eepy"), &typepaths, &strings);

		assert_eq!(row_count(&report), 0);
		assert_eq!(hidden, 2);
	}

	#[test]
	fn a_sleeping_proc_rule_for_another_proc_hides_nothing() {
		let mut report = ScanReport::default();
		report.suspended_proc_list_owners.push(proc_owner(10, 40));
		report.list_findings.push(list_finding(10));

		let hidden = filter_with(&mut report, &rules("/proc/other"), &typepaths, &strings);

		assert_eq!(hidden, 0);
		assert_eq!(row_count(&report), 2);
	}

	#[test]
	fn a_proc_field_rule_drops_that_slot_kind_and_keeps_the_rest() {
		let mut report = ScanReport::default();
		report
			.suspended_proc_findings
			.push(proc_finding(ProcField::Arg));
		report
			.suspended_proc_findings
			.push(proc_finding(ProcField::Local));

		filter_with(&mut report, &rules("/proc/eepy.arg"), &typepaths, &strings);

		assert_eq!(report.suspended_proc_findings.len(), 1);
		assert_eq!(report.suspended_proc_findings[0].field, ProcField::Local);
	}

	#[test]
	fn shared_list_survives_filtering_but_pure_garbage_list_is_dropped() {
		let mut report = ScanReport::default();

		// list 10: owned by both the garbage subsystem AND an innocent datum -
		// a real leak path exists through the innocent owner, so its finding
		// must survive.
		report.list_owners.push(datum_owner(GARBAGE, 10));
		report.list_owners.push(ListOwner {
			holder_id: 2,
			var_name_id: 5,
			..datum_owner(200, 10)
		});
		report.list_findings.push(list_finding(10));

		// list 20: owned ONLY by the garbage subsystem - pure noise, drop it.
		report.list_owners.push(datum_owner(GARBAGE, 20));
		report.list_findings.push(list_finding(20));

		filter_garbage(&mut report);

		let surviving_lists = surviving(&report);
		assert!(
			surviving_lists.contains(&Container::List(10)),
			"shared list must keep its real leak path"
		);
		assert!(
			!surviving_lists.contains(&Container::List(20)),
			"purely-garbage list should still be filtered"
		);
	}

	#[test]
	fn a_garbage_list_a_sleeping_proc_also_holds_keeps_its_finding() {
		// The sleeping proc's owner rows live in their own vec, so the list
		// owner map cannot see them. Without the explicit check this list looks
		// purely-garbage and its finding is dropped - a real leak going quiet.
		let mut report = ScanReport::default();
		report.list_owners.push(datum_owner(GARBAGE, 10));
		report.suspended_proc_list_owners.push(proc_owner(10, 40));
		report.list_findings.push(list_finding(10));

		filter_garbage(&mut report);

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

		report.list_owners.push(datum_owner(GARBAGE, 10));
		report.list_owners.push(list_owner(10, 20));
		report.list_owners.push(list_owner(20, 10));

		report.list_owners.push(datum_owner(GARBAGE, 30));
		report.list_owners.push(list_owner(30, 40));
		report.list_owners.push(ListOwner {
			holder_id: 2,
			..datum_owner(200, 40)
		});

		report
			.list_findings
			.extend([10, 20, 30, 40, 50].into_iter().map(list_finding));

		filter_garbage(&mut report);

		assert_eq!(surviving(&report), vec![
			Container::List(40),
			Container::List(50)
		]);
		assert_eq!(report.list_owners.len(), 1);
		assert_eq!(report.list_owners[0].holder_id, 2);
		assert_eq!(report.list_owners[0].held, Container::List(40));
	}

	/// Ignored `GLOB.cache` and a live sleeping proc both hold container `a`,
	/// and `a` holds list 20, which holds the victim.
	fn shared_through(a: Container) -> ScanReport {
		let mut report = ScanReport::default();
		report.list_owners.push(ListOwner {
			holder_kind: HolderKind::GlobalVar,
			holder_id: 0,
			var_name_id: 50,
			type_id: u32::MAX,
			held: a,
			slot: ListOwnerSlot::Var,
		});
		report
			.suspended_proc_list_owners
			.push(SuspendedProcListOwner {
				held: a,
				..proc_owner(0, 40)
			});
		report
			.list_owners
			.push(container_owner(a, Container::List(20)));
		report.list_findings.push(list_finding(20));
		report
	}

	fn cache_strings(id: u32) -> Option<String> {
		(id == 50)
			.then(|| "cache".to_string())
			.or_else(|| strings(id))
	}

	#[test]
	fn a_list_an_ignored_global_and_a_live_proc_reach_through_a_shared_container_is_kept() {
		// The proc really reaches list 20 through `a`, so neither 20's finding
		// nor the row saying `a` holds it may go, whichever kind `a` is.
		for a in [Container::List(10), Container::Alist(10)] {
			let mut report = shared_through(a);

			filter_with(
				&mut report,
				&rules("GLOB.cache"),
				&typepaths,
				&cache_strings,
			);

			assert_eq!(surviving(&report), vec![Container::List(20)], "via {a:?}");
			let rows: Vec<(HolderKind, Container)> = report
				.list_owners
				.iter()
				.map(|o| (o.holder_kind, o.held))
				.collect();
			assert_eq!(
				rows,
				vec![(a.holder().0, Container::List(20))],
				"the global's row goes, the container's row stays, via {a:?}"
			);
		}
	}

	#[test]
	fn a_list_only_an_ignored_global_reaches_through_an_alist_is_dropped() {
		// The same chain with the proc ignored too: nothing live reaches it.
		let mut report = shared_through(Container::Alist(10));

		filter_with(
			&mut report,
			&rules("GLOB.cache\n/proc/eepy"),
			&typepaths,
			&cache_strings,
		);

		assert_eq!(row_count(&report), 0);
	}

	#[test]
	fn an_alist_and_a_list_with_the_same_number_are_not_confused() {
		// GLOB.cache (ignored) holds alist 10; a live datum holds list 10. Each
		// holds the victim. Keyed on bare ids, the live list 10 would keep the
		// alist alive.
		let mut report = ScanReport::default();
		report.list_owners.push(ListOwner {
			holder_kind: HolderKind::GlobalVar,
			holder_id: 0,
			var_name_id: 50,
			type_id: u32::MAX,
			held: Container::Alist(10),
			slot: ListOwnerSlot::Var,
		});
		report.list_owners.push(datum_owner(REAGENTS, 10));
		report.list_findings.push(list_finding(10));
		report.list_findings.push(ListFinding {
			container: Container::Alist(10),
			slot: ListSlot::Assoc,
			length: 1,
			ref_count: 1,
		});

		filter_with(
			&mut report,
			&rules("GLOB.cache"),
			&typepaths,
			&cache_strings,
		);

		assert_eq!(surviving(&report), vec![Container::List(10)]);
	}
}
