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
	refscanner_run_turf_vis_contents_test()

/obj/refscanner_vis_member

// An obj held only by a turf's vis_contents. That list lives in the turf's
// cell-tracking node, not its var node, so this is the other per-cell table.
// Checked with scan_now rather than del(): whether del() on an obj empties the
// vis vectors before erase_ref runs is not known, and this is about the walk.
/proc/refscanner_run_turf_vis_contents_test()
	var/turf/t = locate(2, 1, 1)
	var/obj/refscanner_vis_member/member = new()
	t.vis_contents += member

	refscanner_clear()
	var/error = refscanner_scan_now(member)
	refscanner_assert(!length(error), "turfs: scan_now accepts the vis member ([error])")
	var/json = call_ext(REFSCANNER_DLL, "refscanner_get_findings_json")()
	var/list/findings = json ? (json_decode(json) || list()) : list()
	refscanner_expect(findings, "turfs: turf vis_contents", list(
		"holder_kind" = "turf",
		"var_name" = "vis_contents",
	))

	t.vis_contents -= member
	del(member)
