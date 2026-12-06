// Assoc keys: a datum used as a /list key (folded into one list_key row per
// README.md "Assoc keys"), and a datum used as an /alist key (owning
// reference with no other home).

var/global/list/refscanner_global_key_holder

/proc/refscanner_run_keys_tests()
	refscanner_run_list_key_test()
	refscanner_run_alist_key_test()

/proc/refscanner_run_list_key_test()
	var/datum/refscanner_test_victim/victim = new()
	var/list/L = list()
	// Two vector slots plus the key itself - folded into one list_key row
	// with folded_vector_rows=2 rather than three separate rows.
	L += victim
	L += victim
	L[victim] = 1
	refscanner_global_key_holder = L

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "keys: list key folds vector rows", list(
		"holder_kind" = "list_key",
		"folded_vector_rows" = 2,
	))

	refscanner_global_key_holder = null

/proc/refscanner_run_alist_key_test()
	var/datum/refscanner_test_victim/victim = new()
	var/list/L = alist()
	L[victim] = 1
	refscanner_global_key_holder = L

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "keys: alist key", list(
		"holder_kind" = "alist_key",
	))

	refscanner_global_key_holder = null
