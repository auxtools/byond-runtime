// datum_refscanner interface
//
// Usage:
//   1. refscanner_init()   - load the extension (once at startup)
//   2. refscanner_arm()    - arm for the next erasure event
//   3. del(suspect)        - trigger the erasure you want to inspect
//   4. refscanner_report() - print findings to world.log; clears state
//
// The scanner fires on the very next erasure after arm(), then disarms.
// Call refscanner_disarm() to cancel without waiting.
//
// For a real hard delete, call refscanner_scan_now(suspect) instead of arm()
// right before del(suspect). Any other erase can take the arm first, and
// BYOND deletes an obj or mob's contents before its own erase runs, so the
// arm path never sees an item inside the suspect pointing back at it.

// The crate builds a .dll on Windows and a lib*.so on Linux - pick the right
// name at call time rather than hardcoding the Windows one.
#define REFSCANNER_DLL _refscanner_dll_name()

/proc/_refscanner_dll_name()
	var/static/cached
	if(cached)
		return cached
	cached = world.GetConfig("env", "REFSCANNER_DLL")
	if(!cached)
		// the ./ makes Linux look in the world's folder rather than the system's
		cached = (world.system_type == MS_WINDOWS) ? "datum_refscanner.dll" : "./libdatum_refscanner.so"
	return cached

/proc/refscanner_init()
	return call_ext(REFSCANNER_DLL, "refscanner_init")()

/proc/refscanner_arm()
	return call_ext(REFSCANNER_DLL, "refscanner_arm")()

/proc/refscanner_disarm()
	return call_ext(REFSCANNER_DLL, "refscanner_disarm")()

/proc/refscanner_clear()
	return call_ext(REFSCANNER_DLL, "refscanner_clear")()

// Scans for everything holding `thing` right now without deleting it. Read the
// results with refscanner_report(). Returns "" or why it did not scan.
/proc/refscanner_scan_now(thing)
	return call_ext(REFSCANNER_DLL, "refscanner_scan_now")("\ref[thing]")

// Returns the decoded coverage report describing which tables this build
// supports: an assoc list with "build", "complete", "scanned",
// "forward_validated", "fallback", and "unavailable" keys. On a build with
// only partial support, "complete" is FALSE and "unavailable" lists the
// skipped tables. Returns null before init.
/proc/refscanner_coverage()
	var/json = call_ext(REFSCANNER_DLL, "refscanner_get_coverage")()
	if(!json)
		return null
	return json_decode(json)

// Print a human-readable findings report to world.log.
// Returns the number of entries printed, or 0 if no findings.
//
// Example output:
//   === refscanner: 3 finding(s) ===
//   [finding]    datum #42 (/datum/reagents).reagent_list
//   [list]       list #88 [index 2] (len=5, refs=3)
//   [list_key]   list #93 [key] (len=5, refs=3)
//   [alist_key]  alist #7 [key]
//   [list_owner] datum #42 (/datum/reagents).reagent_list -> list #88
//   ===
/proc/refscanner_report()
	var/json = call_ext(REFSCANNER_DLL, "refscanner_get_findings_json")()
	if(!json)
		world.log << "refscanner: no findings"
		return 0
	var/list/findings = json_decode(json)
	if(!findings || !findings.len)
		world.log << "refscanner: no findings"
		return 0

	world.log << "=== refscanner: [findings.len] finding(s) ==="
	for(var/list/entry in findings)
		world.log << _refscanner_fmt_entry(entry)
	world.log << "==="
	return findings.len

/proc/_refscanner_fmt_entry(list/f)
	var/kind = f["holder_kind"]
	switch(kind)
		if("list")
			// The list itself holds the leaked reference directly (vector slot).
			return "\[list\]       list #[f["list_id"]] \[index [f["index"]]\] (len=[f["length"]], refs=[f["ref_count"]])"

		if("list_assoc_value")
			// The datum is held as an assoc value inside this list.
			return "\[list_assoc\]  list #[f["list_id"]] (assoc value) (len=[f["length"]], refs=[f["ref_count"]])"

		if("list_key")
			// The datum is used as an assoc key in this list. A list keeps its keys
			// in the same array as its plain elements, so this row stands in for the
			// element row(s) that would otherwise say the same thing less usefully.
			// More than one only when the datum sits in several element slots behind
			// the single tree node - each is a separate reference to release.
			var/folded = f["folded_vector_rows"]
			var/extra = (folded > 1) ? " in [folded] element slots" : ""
			return "\[list_key\]   list #[f["list_id"]] \[key[extra]\] (len=[f["length"]], refs=[f["ref_count"]])"

		if("alist_key")
			// The datum is used as a key in this alist. An alist has no element
			// array, so this is the only place the reference exists.
			return "\[alist_key\]  alist #[f["alist_id"]] \[key\]"

		if("list_owner")
			// A var or list slot holds a list that contains the leaked reference.
			var/owner_kind = f["owner_kind"]
			// Not `src`: DM reserves that name, and declaring it here was a hard
			// compile error that went unnoticed because nothing ever built the shim.
			var/owner_desc
			if(owner_kind == "list")
				if(f["slot"] == "assoc_value")
					if(f["key"])
						owner_desc = "list #[f["holder_id"]] \[assoc value key \"[f["key"]]\"\]"
					else
						owner_desc = "list #[f["holder_id"]] \[assoc value\]"
				else
					owner_desc = "list #[f["holder_id"]] \[index [f["index"]]\]"
			else
				owner_desc = _refscanner_fmt_holder(owner_kind, f["holder_id"], f["typepath"], f["var_name"])
			return "\[list_owner\] [owner_desc] -> list #[f["list_id"]]"

		if("suspended_proc")
			// A sleeping or waiting proc holds the reference: a local, an
			// argument, a loop's list copy, a half-done expression, or src/usr/dot.
			var/proc_name = f["proc_name"] || "?proc"
			var/loc = f["filename"] ? "[f["filename"]]:[f["line"]]" : "?"
			return "\[suspended_proc\] [proc_name] [_refscanner_fmt_proc_slot(f)] @ [loc]"

		if("suspended_proc_list_owner")
			// Same, except the slot holds a list that contains the reference
			// rather than the reference itself.
			var/owner_name = f["proc_name"] || "?proc"
			var/owner_loc = f["filename"] ? "[f["filename"]]:[f["line"]]" : "?"
			return "\[susp_owner\] [owner_name] [_refscanner_fmt_proc_slot(f)] @ [owner_loc] -> list #[f["list_id"]]"

		else
			// A datum/obj/mob/global var holds the leaked reference directly.
			return "\[finding\]    [_refscanner_fmt_holder(kind, f["holder_id"], f["typepath"], f["var_name"])]"

// "arg#1", "loop#0", or ".usr" for a slot with no index.
/proc/_refscanner_fmt_proc_slot(list/f)
	if(isnull(f["index"]))
		return ".[f["field"]]"
	return "[f["field"]]#[f["index"]]"

// Format "datum #42 (/datum/foo).bar" style descriptions.
/proc/_refscanner_fmt_holder(kind, holder_id, typepath, var_name)
	var/label
	switch(kind)
		if("datum")      label = "datum #[holder_id]"
		if("atom_a")     label = "obj #[holder_id]"
		if("atom_b")     label = "mob #[holder_id]"
		if("global_var") label = "global #[holder_id]"
		else             label = "[kind] #[holder_id]"
	if(typepath)
		label += " ([typepath])"
	if(var_name)
		label += ".[var_name]"
	return label
