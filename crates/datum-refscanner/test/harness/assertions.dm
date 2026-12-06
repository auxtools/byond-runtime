// Shared test harness helpers.

var/static/refscanner_test_failures = 0

/proc/refscanner_test_reset()
	refscanner_test_failures = 0

/proc/refscanner_assert(condition, label)
	if(condition)
		world.log << "PASS: [label]"
	else
		world.log << "FAIL: [label]"
		refscanner_test_failures++

/proc/refscanner_assert_eq(label, got, expected)
	if(got == expected)
		world.log << "PASS: [label] = [got]"
	else
		world.log << "FAIL: [label]: expected [expected], got [got]"
		refscanner_test_failures++

/proc/refscanner_test_finish()
	if(refscanner_test_failures == 0)
		world.log << "=== ALL TESTS PASSED ==="
		world.log << "REFSCANNER_TEST_RESULT: PASS"
	else
		world.log << "=== [refscanner_test_failures] TEST(S) FAILED ==="
		world.log << "REFSCANNER_TEST_RESULT: FAIL [refscanner_test_failures]"
	return refscanner_test_failures == 0
