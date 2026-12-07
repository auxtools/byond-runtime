// datum-refscanner DM shim. See README.md for details.
// Prefer refscanner_scan_now(suspect) before del(suspect) for real hard deletes;
// refscanner_arm() catches the next erase_ref call (any free) and misses contents
// already freed before an atom's own erase.

#ifndef REFSCANNER_DLL
#define REFSCANNER_DLL _refscanner_dll_name()
#endif

/proc/_refscanner_dll_name()
	var/static/cached
	if(!cached)
		cached = world.GetConfig("env", "REFSCANNER_DLL") || (world.system_type == MS_WINDOWS ? "datum_refscanner.dll" : "./libdatum_refscanner.so")
	return cached

/proc/refscanner_init()
	return call_ext(REFSCANNER_DLL, "refscanner_init")()

/proc/refscanner_arm()
	return call_ext(REFSCANNER_DLL, "refscanner_arm")()

/proc/refscanner_disarm()
	return call_ext(REFSCANNER_DLL, "refscanner_disarm")()

/proc/refscanner_clear()
	return call_ext(REFSCANNER_DLL, "refscanner_clear")()

// Scans live references without deleting; returns "" or an error.
/proc/refscanner_scan_now(thing)
	return call_ext(REFSCANNER_DLL, "refscanner_scan_now")("\ref[thing]")

// Returns decoded coverage map, or null before init.
/proc/refscanner_coverage()
	var/json = call_ext(REFSCANNER_DLL, "refscanner_get_coverage")()
	return json ? json_decode(json) : null

// Replaces the ignore rules, a list of strings: "/type", "/type.var", "GLOB.name",
// "/proc/name" or "/proc/name.field". Returns "" or the first bad line. An empty
// list clears them.
/proc/refscanner_ignore(list/rules)
	return call_ext(REFSCANNER_DLL, "refscanner_set_ignore")(rules.Join("\n"))

// How many rows the ignore rules hid from what is buffered. Read it before
// refscanner_report(), which empties the buffer.
/proc/refscanner_hidden_count()
	return text2num(call_ext(REFSCANNER_DLL, "refscanner_get_hidden_count")())

// Logs findings to world.log and clears the buffer. Returns finding count.
/proc/refscanner_report()
	var/hidden = refscanner_hidden_count()
	var/json = call_ext(REFSCANNER_DLL, "refscanner_get_findings_json")()
	var/list/findings = json ? json_decode(json) : null
	if(hidden)
		world.log << "refscanner: [hidden] row(s) hidden by ignore rules"
	if(!length(findings))
		world.log << "refscanner: no findings"
		return 0

	world.log << "=== refscanner: [findings.len] finding(s) ==="
	for(var/list/entry in findings)
		world.log << _refscanner_fmt_entry(entry)
	world.log << "==="
	return findings.len

/proc/_refscanner_fmt_entry(list/entry)
	var/kind = entry["holder_kind"]
	switch(kind)
		if("list")
			return "\[list\]       list #[entry["list_id"]] \[index [entry["index"]]\] (len=[entry["length"]], refs=[entry["ref_count"]])"

		if("list_assoc_value")
			return "\[list_assoc\]  list #[entry["list_id"]] (assoc value) (len=[entry["length"]], refs=[entry["ref_count"]])"

		if("list_key")
			var/folded = entry["folded_vector_rows"]
			var/extra = folded > 1 ? " in [folded] element slots" : ""
			return "\[list_key\]   list #[entry["list_id"]] \[key[extra]\] (len=[entry["length"]], refs=[entry["ref_count"]])"

		if("alist_value")
			return "\[alist_value\] alist #[entry["alist_id"]] (value) (len=[entry["length"]], refs=[entry["ref_count"]])"

		if("alist_key")
			return "\[alist_key\]  alist #[entry["alist_id"]] \[key\] (len=[entry["length"]], refs=[entry["ref_count"]])"

		if("list_owner")
			var/owner_desc
			var/owner_kind = entry["owner_kind"]
			if(owner_kind == "list" || owner_kind == "alist")
				if(entry["slot"] == "assoc_value")
					var/key_part = entry["key"] ? " key \"[entry["key"]]\"" : ""
					owner_desc = "[owner_kind] #[entry["holder_id"]] \[assoc value[key_part]\]"
				else if(entry["slot"] == "key")
					owner_desc = "alist #[entry["holder_id"]] \[key\]"
				else
					owner_desc = "list #[entry["holder_id"]] \[index [entry["index"]]\]"
			else
				owner_desc = _refscanner_fmt_holder(owner_kind, entry["holder_id"], entry["typepath"], entry["var_name"])
			return "\[list_owner\] [owner_desc] -> [_refscanner_fmt_held(entry)]"

		if("suspended_proc", "suspended_proc_list_owner")
			var/proc_name = entry["proc_name"] || "?proc"
			var/loc = entry["filename"] ? "[entry["filename"]]:[entry["line"]]" : "?"
			var/slot = isnull(entry["index"]) ? ".[entry["field"]]" : "[entry["field"]]#[entry["index"]]"
			if(kind == "suspended_proc")
				return "\[suspended_proc\] [proc_name] [slot] @ [loc]"
			return "\[susp_owner\] [proc_name] [slot] @ [loc] -> [_refscanner_fmt_held(entry)]"

		else
			return "\[finding\]    [_refscanner_fmt_holder(kind, entry["holder_id"], entry["typepath"], entry["var_name"])]"

// An owner row carries exactly one of list_id and alist_id: the two number
// separately, so list #7 and alist #7 are different containers.
/proc/_refscanner_fmt_held(list/entry)
	if(!isnull(entry["alist_id"]))
		return "alist #[entry["alist_id"]]"
	return "list #[entry["list_id"]]"

/proc/_refscanner_fmt_holder(kind, holder_id, typepath, var_name)
	var/static/list/prefixes = list(
		"atom_a" = "obj",
		"atom_b" = "mob",
		"global_var" = "global",
	)
	var/label = "[prefixes[kind] || kind] #[holder_id]"
	if(typepath)
		label += " ([typepath])"
	if(var_name)
		label += ".[var_name]"
	return label
