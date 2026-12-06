// Direct datum/obj/mob/global var holders - the storage kinds
// erase_ref() itself scans, so BYOND may clean these up on its own. The
// scanner still has to see them pre-erasure.

/datum/refscanner_test_victim

/datum/refscanner_test_holder
	var/datum/refscanner_test_victim/held_ref

/obj/refscanner_test_obj
	var/datum/refscanner_test_victim/held_ref

/mob/refscanner_test_mob
	var/datum/refscanner_test_victim/held_ref

var/global/datum/refscanner_test_victim/refscanner_global_holder

/proc/refscanner_run_direct_vars_tests()
	var/datum/refscanner_test_holder/holder = new()
	var/obj/refscanner_test_obj/o = new()
	var/mob/refscanner_test_mob/m = new()
	var/datum/refscanner_test_victim/victim = new()
	holder.held_ref = victim
	o.held_ref = victim
	m.held_ref = victim
	refscanner_global_holder = victim

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "direct_vars: datum var", list(
		"holder_kind" = "datum",
		"typepath" = "/datum/refscanner_test_holder",
		"var_name" = "held_ref",
	))
	refscanner_expect(findings, "direct_vars: obj (atom_a) var", list(
		"holder_kind" = "atom_a",
		"var_name" = "held_ref",
	))
	refscanner_expect(findings, "direct_vars: mob (atom_b) var", list(
		"holder_kind" = "atom_b",
		"var_name" = "held_ref",
	))
	refscanner_expect(findings, "direct_vars: global var", list(
		"holder_kind" = "global_var",
		"var_name" = "GLOB.refscanner_global_holder",
	))

	holder.held_ref = null
	o.held_ref = null
	m.held_ref = null
	refscanner_global_holder = null
	del(holder)
	del(o)
	del(m)
