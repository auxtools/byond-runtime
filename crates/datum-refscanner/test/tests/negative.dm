// The anti-vacuity control: proves an empty findings list means "scanned and
// found nothing", not "the hook never fired". Nulling every tracked reference
// before del() would be vacuous - with the last ref gone BYOND frees the
// victim itself and erasure may never run. Instead the victim is kept alive
// by exactly one reference the scanner deliberately does not walk: a local
// of the running proc (the scanner walks suspended_procs, not the live
// frame), so del() here definitely reaches erase_ref.

/proc/refscanner_run_negative_test()
	var/datum/refscanner_test_victim/victim = new()

	refscanner_clear()
	refscanner_arm()
	del(victim)
	var/json = call_ext(REFSCANNER_DLL, "refscanner_get_findings_json")()
	var/list/findings = json ? (json_decode(json) || list()) : list()
	refscanner_expect_count(findings, "negative: no findings", 0)

	var/debug = refscanner_debug_text()
	refscanner_assert(findtext(debug, "pre-erasure scan summary: findings=0") != 0, \
		"negative: pre-erasure scan actually ran and found nothing")
