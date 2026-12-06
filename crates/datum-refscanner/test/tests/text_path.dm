// refscanner_get_findings (the text path) and refscanner_get_findings_json
// drain the same native buffer - whichever runs first empties it for the
// other. Every other scenario reads JSON only, so this is the one place the
// text path gets exercised at all.

/proc/refscanner_run_text_path_test()
	var/datum/refscanner_test_holder/holder = new()
	var/datum/refscanner_test_victim/victim = new()
	holder.held_ref = victim

	refscanner_clear()
	refscanner_arm()
	del(victim)
	var/text = call_ext(REFSCANNER_DLL, "refscanner_get_findings")()
	refscanner_assert(findtext(text, "holder_kind=datum") != 0, "text_path: text findings contain holder_kind=datum")

	holder.held_ref = null
	del(holder)
