// Test harness. Runs automatically on world start, logs PASS/FAIL, then exits.

/proc/run_tests()
	world.log << "=== datum_refscanner tests ==="
	refscanner_test_reset()

	refscanner_run_direct_vars_tests()
	refscanner_run_lists_tests()
	refscanner_run_keys_tests()
	refscanner_run_alists_tests()
	refscanner_run_suspended_tests()
	refscanner_run_suspended_list_owner_test()
	refscanner_run_frame_slot_tests()
	refscanner_run_turfs_tests()
	refscanner_run_text_path_test()
	refscanner_run_scan_now_tests()
	refscanner_run_ignore_tests()
	refscanner_run_negative_test()

	return refscanner_test_finish()
