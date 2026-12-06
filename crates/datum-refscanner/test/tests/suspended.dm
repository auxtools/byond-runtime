// A sleeping proc's local variable holding the victim. Nothing else
// references victim, so this is the only reference the scanner has to find
// off the suspended-procs table rather than a VarBlock.

/proc/refscanner_eepy_holder(datum/refscanner_test_victim/v)
	sleep(50)

/proc/refscanner_run_suspended_tests()
	var/datum/refscanner_test_victim/victim = new()
	spawn()
		refscanner_eepy_holder(victim)
	// spawn() only queues the child; it does not run until this proc yields.
	// Without this sleep the child never reaches its own sleep() and never
	// lands in suspended_procs before the del() below.
	sleep(1)

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "suspended: proc local", list(
		"holder_kind" = "suspended_proc",
		"field" = "local",
	))

// The same hole one level down: the sleeping frame holds a *list* that contains
// the victim, rather than the victim itself.
/proc/refscanner_run_suspended_list_owner_test()
	var/datum/refscanner_test_victim/victim = new()
	spawn()
		var/list/holding = list(victim)
		sleep(50)
		// Read it after the sleep so the compiler cannot drop the local.
		holding.len
	sleep(1)

	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, "suspended: proc local holds list", list(
		"holder_kind" = "suspended_proc_list_owner",
		"field" = "local",
	))

	// `refscanner_report` is never called from a test, so this is the only thing
	// that runs `_refscanner_fmt_entry`'s new branch rather than only compiling
	// it. A missing branch falls through to the `else`, which prints "\[finding\]".
	for(var/list/entry in findings)
		if(entry["holder_kind"] != "suspended_proc_list_owner")
			continue
		var/line = _refscanner_fmt_entry(entry)
		refscanner_assert(
			findtext(line, "\[susp_owner\]") == 1 && findtext(line, "-> list #"),
			"suspended: list-owner entry formats as susp_owner, got [line]"
		)
		break

// Every scenario below parks a frame where exactly one slot holds the victim,
// and the scenario proc keeps its own local to `del()` with. That local is on
// the running call chain, which the scanner never walks (see negative.dm).
//
// The parked procs are `waitfor = FALSE` so their caller carries on at the
// sleep instead of being parked with them. Without that the scenario proc
// itself would be on the queue, holding the victim in a local.

// Hands the victim over through a global that it clears on the way out, so a
// call's argument or result can carry the victim with no variable holding it.
var/global/datum/refscanner_test_victim/refscanner_handoff

/proc/refscanner_take_victim()
	. = refscanner_handoff
	refscanner_handoff = null

/proc/refscanner_nap()
	sleep(50)

/proc/refscanner_two_args(a, b)

/proc/refscanner_eepy_arg(datum/refscanner_test_victim/v)
	set waitfor = FALSE
	sleep(50)

/proc/refscanner_eepy_caller()
	set waitfor = FALSE
	refscanner_eepy_callee(refscanner_take_victim())

/proc/refscanner_eepy_callee(datum/refscanner_test_victim/v)
	sleep(50)

// The loop variable holds the decoy; the victim is only in the loop's copy of
// the list, since the list itself is emptied.
/proc/refscanner_eepy_loop(list/L)
	set waitfor = FALSE
	for(var/x in L)
		L.Cut()
		sleep(50)

/proc/refscanner_eepy_outer_loop(list/L)
	set waitfor = FALSE
	for(var/x in L)
		L.Cut()
		for(var/y in list("inner"))
			sleep(50)

// The victim is the first argument, already evaluated and waiting on the
// operand stack while the second one sleeps.
/proc/refscanner_eepy_mid_expression()
	set waitfor = FALSE
	refscanner_two_args(refscanner_take_victim(), refscanner_nap())

// Reading `v.tag` leaves `v` in the cache register, and nothing clears it.
/proc/refscanner_eepy_cache()
	set waitfor = FALSE
	var/datum/refscanner_test_victim/v = refscanner_take_victim()
	var/t = v.tag
	v = null
	sleep(50)
	return t

// `shell()` parks the proc in the client-wait table rather than the sleep
// queue until the command finishes. The harness runs DreamDaemon with
// `-trusted`, which `shell()` needs.
/proc/refscanner_wait_on_shell(datum/refscanner_test_victim/v)
	set waitfor = FALSE
	shell(world.system_type == MS_WINDOWS ? "ping -n 4 127.0.0.1 > nul" : "sleep 3")

/proc/refscanner_expect_frame_slot(label, datum/refscanner_test_victim/victim, field, proc_name)
	var/list/findings = refscanner_run_scenario(victim)
	refscanner_expect(findings, label, list(
		"holder_kind" = "suspended_proc",
		"field" = field,
		"proc_name" = proc_name,
	))

/proc/refscanner_run_frame_slot_tests()
	var/datum/refscanner_test_victim/victim = new()
	refscanner_eepy_arg(victim)
	refscanner_expect_frame_slot("suspended: proc argument", victim, "arg", "/proc/refscanner_eepy_arg")

	victim = new()
	refscanner_handoff = victim
	refscanner_eepy_caller()
	refscanner_expect_frame_slot("suspended: callee argument", victim, "arg", "/proc/refscanner_eepy_callee")

	victim = new()
	refscanner_eepy_loop(list("decoy", victim))
	refscanner_expect_frame_slot("suspended: loop copy", victim, "loop", "/proc/refscanner_eepy_loop")

	victim = new()
	refscanner_eepy_outer_loop(list("decoy", victim))
	refscanner_expect_frame_slot("suspended: outer loop copy", victim, "outer_loop", "/proc/refscanner_eepy_outer_loop")

	victim = new()
	refscanner_handoff = victim
	refscanner_eepy_mid_expression()
	refscanner_expect_frame_slot("suspended: operand stack", victim, "stack", "/proc/refscanner_eepy_mid_expression")

	victim = new()
	refscanner_handoff = victim
	refscanner_eepy_cache()
	refscanner_expect_frame_slot("suspended: cache register", victim, "cache", "/proc/refscanner_eepy_cache")

	victim = new()
	refscanner_wait_on_shell(victim)
	refscanner_expect_frame_slot("waiting: shell() argument", victim, "arg", "/proc/refscanner_wait_on_shell")
