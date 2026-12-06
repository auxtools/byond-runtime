// refscanner_scan_now: the scan with no delete. The shape it exists for is a
// mob held by an item in its own contents - BYOND deletes contents before the
// mob's erase runs, so only a scan taken before del() can see that holder.

/obj/refscanner_test_organ
	var/mob/owner

/mob/refscanner_test_body

/proc/refscanner_run_scan_now_tests()
	var/mob/refscanner_test_body/body = new()
	var/obj/refscanner_test_organ/organ = new(body)
	organ.owner = body

	refscanner_clear()
	var/error = refscanner_scan_now(body)
	refscanner_assert(!length(error), "scan_now: accepts a ref ([error])")
	var/json = call_ext(REFSCANNER_DLL, "refscanner_get_findings_json")()
	var/list/findings = json ? (json_decode(json) || list()) : list()
	refscanner_expect(findings, "scan_now: item in the mob's contents pointing back at it", list(
		"holder_kind" = "atom_a",
		"var_name" = "owner",
	))

	// straight to call_ext: the wrapper would \ref the string itself, which is a valid ref
	error = call_ext(REFSCANNER_DLL, "refscanner_scan_now")("not a ref")
	refscanner_assert(length(error), "scan_now: rejects a string that is not a ref")

	organ.owner = null
	del(organ)
	del(body)
