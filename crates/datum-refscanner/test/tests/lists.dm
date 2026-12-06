// List storage: a plain vector element, a chain of nested list owners, and an
// associative value. erase_ref() never scans list contents (README.md
// "List refs and erasure"), so every one of these depends entirely on the
// scanner - BYOND cannot clean any of them up on its own.

var/global/list/refscanner_global_list_holder

/proc/refscanner_run_lists_tests()
	refscanner_run_plain_element_test()
	refscanner_run_nested_owner_chain_test()
	refscanner_run_assoc_value_test()

/proc/refscanner_run_plain_element_test()
	var/datum/refscanner_test_victim/victim = new()
	refscanner_global_list_holder = list(victim)

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "lists: plain element", list(
		"holder_kind" = "list",
		"index" = 0,
	))
	refscanner_expect(findings, "lists: plain element owner", list(
		"holder_kind" = "list_owner",
		"owner_kind" = "global_var",
		"var_name" = "GLOB.refscanner_global_list_holder",
	))

	refscanner_global_list_holder = null

/proc/refscanner_run_nested_owner_chain_test()
	var/datum/refscanner_test_victim/victim = new()
	var/list/inner = list(victim)
	var/list/outer = list(inner)
	refscanner_global_list_holder = outer

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_check_owner_chain(findings, "lists: nested owner chain")

	refscanner_global_list_holder = null

/proc/refscanner_run_assoc_value_test()
	var/datum/refscanner_test_victim/victim = new()
	refscanner_global_list_holder = list("k" = victim)

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "lists: assoc value", list(
		"holder_kind" = "list_assoc_value",
	))
	refscanner_expect(findings, "lists: assoc value owner", list(
		"holder_kind" = "list_owner",
		"owner_kind" = "global_var",
		"var_name" = "GLOB.refscanner_global_list_holder",
	))

	refscanner_global_list_holder = null

// Walks the BFS chain the owner scan reports for `victim -> inner -> outer ->
// global`, checking each hop's list_id matches the previous hop's holder_id
// instead of asserting a total count - a total is a change-detector against
// the BFS's own ordering, this is a check on the actual chain.
/proc/refscanner_check_owner_chain(list/findings, label)
	var/list/base
	for(var/list/entry in findings)
		if(entry["holder_kind"] == "list" && entry["index"] == 0)
			base = entry
			break
	refscanner_assert(base != null, "[label]: base list finding present")
	if(!base)
		refscanner_dump_debug_on_failure(label)
		return

	var/inner_id = base["list_id"]
	var/list/mid
	for(var/list/entry in findings)
		if(entry["holder_kind"] == "list_owner" && entry["owner_kind"] == "list" && entry["list_id"] == inner_id)
			mid = entry
			break
	refscanner_assert(mid != null, "[label]: middle list_owner links to inner list")
	if(!mid)
		refscanner_dump_debug_on_failure(label)
		return

	var/outer_id = mid["holder_id"]
	var/list/terminal
	for(var/list/entry in findings)
		if(entry["holder_kind"] == "list_owner" && entry["owner_kind"] == "global_var" && entry["list_id"] == outer_id)
			terminal = entry
			break
	refscanner_assert(terminal != null, "[label]: terminal global_var owner links to outer list")
	if(!terminal)
		refscanner_dump_debug_on_failure(label)
		return
	refscanner_assert_eq("[label]: terminal var_name", terminal["var_name"], "GLOB.refscanner_global_list_holder")
