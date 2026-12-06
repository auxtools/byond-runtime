// Scenario driver shared by every tests/*.dm file. REFSCANNER_DLL comes from
// refscanner.dm's #define; the JSON/text/debug procs used here have no
// wrapper in refscanner.dm, so they call_ext directly.

/proc/refscanner_debug_text()
	return call_ext(REFSCANNER_DLL, "refscanner_get_debug")()

// Arms one scan, deletes victim, and returns the decoded JSON findings list
// (never null - empty list when there were none).
/proc/refscanner_run_scenario(datum/victim)
	refscanner_clear()
	refscanner_arm()
	del(victim)
	var/json = call_ext(REFSCANNER_DLL, "refscanner_get_findings_json")()
	return json ? (json_decode(json) || list()) : list()

/proc/refscanner_dump_debug_on_failure(label)
	var/debug = refscanner_debug_text()
	if(debug)
		world.log << "--- native debug for failed scenario [label] ---"
		world.log << debug
		world.log << "--- end debug ---"

// Asserts at least one entry in `findings` matches every key/value pair in
// `want`. Never match on holder_id/list_id - those are runtime-assigned.
/proc/refscanner_expect(list/findings, label, list/want)
	for(var/list/entry in findings)
		var/matches = TRUE
		for(var/key in want)
			if(entry[key] != want[key])
				matches = FALSE
				break
		if(matches)
			refscanner_assert(TRUE, label)
			return TRUE
	refscanner_assert(FALSE, label)
	refscanner_dump_debug_on_failure(label)
	return FALSE

/proc/refscanner_expect_count(list/findings, label, n)
	if(length(findings) != n)
		refscanner_dump_debug_on_failure(label)
	refscanner_assert_eq(label, length(findings), n)
