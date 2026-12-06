// A turf var holding the victim. Turf findings carry the map cell as their
// holder id and no typepath (README.md "Turf vars and alists") because a
// turf's type lives on the map cell record, not the tracking node.

/turf
	var/datum/refscanner_test_victim/held_ref

/proc/refscanner_run_turfs_tests()
	var/turf/t = locate(1, 1, 1)
	var/datum/refscanner_test_victim/victim = new()
	t.held_ref = victim

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "turfs: turf var", list(
		"holder_kind" = "turf",
		"var_name" = "held_ref",
	))

	t.held_ref = null
