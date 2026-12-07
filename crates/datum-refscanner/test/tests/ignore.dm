// Ignore rules: a holder the caller already knows about stays out of the
// findings, and the hidden count says how many rows went. Every case also
// checks that findings + hidden equals the unfiltered total, so a rule cannot
// make a row vanish without being counted.

/datum/refscanner_test_ignored
	var/datum/refscanner_test_victim/held
	var/datum/refscanner_test_victim/other

var/global/datum/refscanner_test_victim/refscanner_ignore_global
var/global/refscanner_ignore_hidden = 0

// `set waitfor = FALSE` rather than spawn(): a spawn() body copies the
// spawner's locals, which would add holders this test did not ask for.
/proc/refscanner_ignore_sleeper(datum/refscanner_test_victim/v)
	set waitfor = FALSE
	var/list/holding = list(v)
	sleep(50)
	// Read after the sleep so the compiler cannot drop the local.
	holding.len

// Scans a live victim and returns the decoded findings. The hidden count lands
// in refscanner_ignore_hidden, read first because the findings call empties
// the buffer.
/proc/refscanner_ignore_scan(datum/victim)
	refscanner_clear()
	var/error = refscanner_scan_now(victim)
	refscanner_assert(!length(error), "ignore: scan_now accepts the victim ([error])")
	refscanner_ignore_hidden = refscanner_hidden_count()
	var/json = call_ext(REFSCANNER_DLL, "refscanner_get_findings_json")()
	return json ? (json_decode(json) || list()) : list()

/proc/refscanner_count_entries(list/findings, list/want)
	var/count = 0
	for(var/list/entry in findings)
		var/matches = TRUE
		for(var/key in want)
			if(entry[key] != want[key])
				matches = FALSE
				break
		if(matches)
			count++
	return count

/proc/refscanner_ignore_expect_rows(list/findings, label, list/want, n)
	refscanner_assert_eq("[label]", refscanner_count_entries(findings, want), n)

/proc/refscanner_run_ignore_tests()
	var/datum/refscanner_test_victim/victim = new()
	var/datum/refscanner_test_ignored/holder = new()
	holder.held = victim
	holder.other = victim
	refscanner_ignore_global = victim

	var/list/held_row = list("holder_kind" = "datum", "var_name" = "held")
	var/list/other_row = list("holder_kind" = "datum", "var_name" = "other")
	var/list/global_row = list("holder_kind" = "global_var", "var_name" = "GLOB.refscanner_ignore_global")

	refscanner_assert(!length(refscanner_ignore(list())), "ignore: an empty list clears the rules")
	var/list/findings = refscanner_ignore_scan(victim)
	var/total = length(findings)
	refscanner_ignore_expect_rows(findings, "ignore: no rules, held", held_row, 1)
	refscanner_ignore_expect_rows(findings, "ignore: no rules, other", other_row, 1)
	refscanner_ignore_expect_rows(findings, "ignore: no rules, global", global_row, 1)
	refscanner_assert_eq("ignore: no rules hide nothing", refscanner_ignore_hidden, 0)

	refscanner_ignore(list("/datum/refscanner_test_ignored.held"))
	findings = refscanner_ignore_scan(victim)
	refscanner_ignore_expect_rows(findings, "ignore: type.var rule hides held", held_row, 0)
	refscanner_ignore_expect_rows(findings, "ignore: type.var rule keeps other", other_row, 1)
	refscanner_ignore_expect_rows(findings, "ignore: type.var rule keeps the global", global_row, 1)
	refscanner_assert_eq("ignore: type.var rule hid one row", refscanner_ignore_hidden, 1)
	refscanner_assert_eq("ignore: type.var rule loses no row uncounted", length(findings) + refscanner_ignore_hidden, total)

	refscanner_ignore(list("/datum/refscanner_test_ignored"))
	findings = refscanner_ignore_scan(victim)
	refscanner_ignore_expect_rows(findings, "ignore: type rule hides held", held_row, 0)
	refscanner_ignore_expect_rows(findings, "ignore: type rule hides other", other_row, 0)
	refscanner_ignore_expect_rows(findings, "ignore: type rule keeps the global", global_row, 1)
	refscanner_assert_eq("ignore: type rule hid two rows", refscanner_ignore_hidden, 2)

	// the bad line must not wipe the rule set above
	var/error = refscanner_ignore(list("/datum/refscanner_test_ignored.held", "not a rule"))
	refscanner_assert(length(error), "ignore: a bad rule is rejected ([error])")
	findings = refscanner_ignore_scan(victim)
	refscanner_ignore_expect_rows(findings, "ignore: a rejected list keeps the old rules", other_row, 0)

	refscanner_ignore(list("GLOB.refscanner_ignore_global"))
	findings = refscanner_ignore_scan(victim)
	refscanner_ignore_expect_rows(findings, "ignore: global rule hides the global", global_row, 0)
	refscanner_ignore_expect_rows(findings, "ignore: global rule keeps held", held_row, 1)
	refscanner_ignore_expect_rows(findings, "ignore: global rule keeps other", other_row, 1)
	refscanner_assert_eq("ignore: global rule hid one row", refscanner_ignore_hidden, 1)

	refscanner_ignore(list())
	findings = refscanner_ignore_scan(victim)
	refscanner_assert_eq("ignore: clearing the rules brings every row back", length(findings), total)
	refscanner_assert_eq("ignore: cleared rules hide nothing", refscanner_ignore_hidden, 0)

	var/datum/refscanner_test_victim/sleeping = new()
	refscanner_ignore_sleeper(sleeping)
	var/list/arg_row = list("holder_kind" = "suspended_proc", "field" = "arg", "proc_name" = "/proc/refscanner_ignore_sleeper")
	var/list/owner_row = list("holder_kind" = "suspended_proc_list_owner", "field" = "local", "proc_name" = "/proc/refscanner_ignore_sleeper")
	var/list/list_row = list("holder_kind" = "list")

	findings = refscanner_ignore_scan(sleeping)
	var/sleeper_total = length(findings)
	refscanner_ignore_expect_rows(findings, "ignore: sleeper, no rules, arg", arg_row, 1)
	refscanner_ignore_expect_rows(findings, "ignore: sleeper, no rules, list owner", owner_row, 1)
	refscanner_ignore_expect_rows(findings, "ignore: sleeper, no rules, list", list_row, 1)

	refscanner_ignore(list("/proc/refscanner_ignore_sleeper.arg"))
	findings = refscanner_ignore_scan(sleeping)
	refscanner_ignore_expect_rows(findings, "ignore: proc.field rule hides the arg", arg_row, 0)
	refscanner_ignore_expect_rows(findings, "ignore: proc.field rule keeps the local's list", owner_row, 1)
	refscanner_assert_eq("ignore: proc.field rule hid one row", refscanner_ignore_hidden, 1)

	refscanner_ignore(list("/proc/refscanner_ignore_sleeper"))
	findings = refscanner_ignore_scan(sleeping)
	refscanner_ignore_expect_rows(findings, "ignore: proc rule hides the arg", arg_row, 0)
	refscanner_ignore_expect_rows(findings, "ignore: proc rule hides the list owner", owner_row, 0)
	refscanner_ignore_expect_rows(findings, "ignore: proc rule hides the list it alone holds", list_row, 0)
	refscanner_assert_eq("ignore: proc rule loses no row uncounted", length(findings) + refscanner_ignore_hidden, sleeper_total)

	// rules outlive refscanner_clear, and the next test file must not inherit them
	refscanner_ignore(list())
	holder.held = null
	holder.other = null
	refscanner_ignore_global = null
	del(holder)
	del(victim)
	del(sleeping)
