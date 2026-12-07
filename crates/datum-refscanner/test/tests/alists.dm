// Alists as list peers: an alist that holds the victim is a container row like
// a list's, and the owner search follows alists both ways - who holds the
// alist, and what the alist holds - at any depth (README.md "List-Owner
// Resolution").
//
// An owner row carries exactly one of list_id and alist_id. Matching on
// "list_id" = null is how these assert that a row holds an alist without
// matching on the runtime-assigned id itself.

var/global/list/refscanner_global_alist_holder

/datum/refscanner_alist_holder
	var/list/held_alist

/proc/refscanner_run_alists_tests()
	refscanner_run_alist_value_test()
	refscanner_run_datum_alist_list_test()
	refscanner_run_list_alist_test()
	refscanner_run_alist_key_list_test()
	refscanner_run_alist_alist_test()
	refscanner_run_suspended_alist_test()

/proc/refscanner_run_alist_value_test()
	var/datum/refscanner_test_victim/victim = new()
	var/list/A = alist()
	A["k"] = victim
	refscanner_global_alist_holder = A

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "alists: alist value", list(
		"holder_kind" = "alist_value",
		"length" = 1,
	))
	refscanner_expect(findings, "alists: global holds the alist", list(
		"holder_kind" = "list_owner",
		"owner_kind" = "global_var",
		"var_name" = "GLOB.refscanner_global_alist_holder",
		"list_id" = null,
	))

	// Runs the shim's new branches rather than only compiling them; a missing
	// branch falls through to the `else`, which prints "\[finding\]".
	for(var/list/entry in findings)
		var/line = _refscanner_fmt_entry(entry)
		if(entry["holder_kind"] == "alist_value")
			refscanner_assert(findtext(line, "\[alist_value\]") == 1, "alists: alist_value formats, got [line]")
		else if(entry["holder_kind"] == "list_owner")
			refscanner_assert(findtext(line, "-> alist #"), "alists: owner of an alist formats as alist, got [line]")

	refscanner_global_alist_holder = null

/proc/refscanner_run_datum_alist_list_test()
	var/datum/refscanner_test_victim/victim = new()
	var/datum/refscanner_alist_holder/holder = new()
	var/list/A = alist()
	A["k"] = list(victim)
	holder.held_alist = A

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "alists: list in an alist", list(
		"holder_kind" = "list",
		"index" = 0,
	))
	refscanner_expect(findings, "alists: the alist owns the list", list(
		"holder_kind" = "list_owner",
		"owner_kind" = "alist",
		"slot" = "assoc_value",
		"key" = "k",
	))
	refscanner_expect(findings, "alists: a datum var owns the alist", list(
		"holder_kind" = "list_owner",
		"owner_kind" = "datum",
		"var_name" = "held_alist",
		"list_id" = null,
	))

	holder.held_alist = null

/proc/refscanner_run_list_alist_test()
	var/datum/refscanner_test_victim/victim = new()
	var/list/A = alist()
	A["k"] = victim
	refscanner_global_alist_holder = list(A)

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "alists: alist in a list", list(
		"holder_kind" = "alist_value",
	))
	refscanner_expect(findings, "alists: the list owns the alist", list(
		"holder_kind" = "list_owner",
		"owner_kind" = "list",
		"index" = 0,
		"list_id" = null,
	))
	refscanner_expect(findings, "alists: global owns the list", list(
		"holder_kind" = "list_owner",
		"owner_kind" = "global_var",
		"var_name" = "GLOB.refscanner_global_alist_holder",
	))

	refscanner_global_alist_holder = null

/proc/refscanner_run_alist_key_list_test()
	var/datum/refscanner_test_victim/victim = new()
	var/list/A = alist()
	A[list(victim)] = 1
	refscanner_global_alist_holder = A

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "alists: list used as an alist key", list(
		"holder_kind" = "list_owner",
		"owner_kind" = "alist",
		"slot" = "key",
	))
	refscanner_expect(findings, "alists: global owns the keyed alist", list(
		"holder_kind" = "list_owner",
		"owner_kind" = "global_var",
		"list_id" = null,
	))

	refscanner_global_alist_holder = null

/proc/refscanner_run_alist_alist_test()
	var/datum/refscanner_test_victim/victim = new()
	var/list/inner = alist()
	inner["i"] = victim
	var/list/outer = alist()
	outer["o"] = inner
	refscanner_global_alist_holder = outer

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "alists: alist in an alist owns it", list(
		"holder_kind" = "list_owner",
		"owner_kind" = "alist",
		"slot" = "assoc_value",
		"key" = "o",
		"list_id" = null,
	))
	refscanner_expect(findings, "alists: global owns the outer alist", list(
		"holder_kind" = "list_owner",
		"owner_kind" = "global_var",
		"list_id" = null,
	))

	refscanner_global_alist_holder = null

/proc/refscanner_run_suspended_alist_test()
	var/datum/refscanner_test_victim/victim = new()
	spawn()
		var/list/holding = alist()
		holding["k"] = victim
		sleep(50)
		// Read it after the sleep so the compiler cannot drop the local.
		. = holding
	sleep(1)

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "alists: sleeping proc local holds an alist", list(
		"holder_kind" = "suspended_proc_list_owner",
		"field" = "local",
		"list_id" = null,
	))
