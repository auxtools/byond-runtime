// Linux 516.1687 only. Gives turfs looks no turf had before, so the turf slot
// hash grows by a known amount, and reads the profiler's samples of it. The
// last part kills every look and adds new ones, which makes turf_slot_gc free
// the dead slots, and the slot count has to fall.
// Needs about 135,000 turfs, so the map is large. It prints the walk's cost at
// each size, which is what the profiler's sampling interval was picked from.
/world
	fps = 20
	maxx = 255
	maxy = 255
	maxz = 3

#define BATCH 5000
// a sample comes every few seconds, so this is generous
#define WAIT_TICKS 2400

/world/New()
	..()
	var/result = byond_tracy_init()
	if(result != "SUCCESS")
		world.log << "TURF_SLOTS FAIL: [result]"
		del(src)
		return
	spawn()
		run_turf_slots()

/proc/turf_slots_fail(why)
	world.log << "TURF_SLOTS FAIL: [why]"
	byond_tracy_stop()
	del(world)

// BYOND bug: if turf_slot_gc runs just as the table reaches 65,536 entries and
// frees nothing, intern hands out id 65535 (the end-of-chain marker) for the
// next look. That record never joins a chain, so the profiler walks one less
// than the number of looks. It happens in this world on every run.
/proc/turf_slots_records(ids)
	return ids > 65535 ? ids - 1 : ids

/proc/turf_slots_status()
	var/list/status = byond_tracy_status()
	return status["turf_slots"]

// Blocks until the profiler has walked the chains once more than it had when
// this was called, so what it returns saw every change made before the call.
/proc/turf_slots_next_sample()
	var/list/before = turf_slots_status()
	for(var/waited in 1 to WAIT_TICKS)
		sleep(world.tick_lag)
		var/list/now = turf_slots_status()
		if(now["walks"] > before["walks"])
			return now
	turf_slots_fail("no sample within [WAIT_TICKS] ticks")

// Every turf in turfs from first to last gets the look named by look(i).
/proc/turf_slots_set_looks(list/turfs, first, last, shared = null)
	for(var/i in first to last)
		var/turf/T = turfs[i]
		T.icon_state = shared ? shared : "slot_[i]"
		if(i % BATCH == 0)
			sleep(world.tick_lag)

/proc/run_turf_slots()
	var/list/turfs = block(locate(1, 1, 1), locate(world.maxx, world.maxy, world.maxz))
	var/error = byond_tracy_start("turf_slots.utracy")
	if(error)
		turf_slots_fail(error)
		return
	var/list/base = turf_slots_next_sample()
	var/start = base["slots"]
	world.log << "TURF_SLOTS start: slots=[start] sample_us=[base["sample_us"]] gc_runs=[base["gc_runs"]]"

	// small step, so growth by exactly the number of new looks is checked
	turf_slots_set_looks(turfs, 1, 3000)
	var/list/step = turf_slots_next_sample()
	world.log << "TURF_SLOTS +3000: slots=[step["slots"]] sample_us=[step["sample_us"]]"
	if(step["slots"] != start + 3000)
		turf_slots_fail("3,000 new looks gave [step["slots"] - start] new slots")
		return

	// station-sized steps: a fresh MetaStation has about 57,000 slots and
	// 106,000 after a round of light toggling. turf_slot_intern runs the GC every
	// couple of thousand new slots (25 runs by 60,000, 49 by 115,000 here), but
	// nothing is dead yet, so nothing is freed.
	turf_slots_set_looks(turfs, 3001, 60000)
	var/list/mid = turf_slots_next_sample()
	world.log << "TURF_SLOTS +60000: slots=[mid["slots"]] sample_us=[mid["sample_us"]] median=[mid["median"]] p90=[mid["p90"]] max=[mid["max"]] gc_runs=[mid["gc_runs"]]"
	if(mid["slots"] != turf_slots_records(start + 60000))
		turf_slots_fail("60,000 new looks gave [mid["slots"] - start] new slots")
		return
	turf_slots_set_looks(turfs, 60001, 115000)
	var/list/peak = turf_slots_next_sample()
	world.log << "TURF_SLOTS +115000: slots=[peak["slots"]] sample_us=[peak["sample_us"]] median=[peak["median"]] p90=[peak["p90"]] max=[peak["max"]] gc_runs=[peak["gc_runs"]]"
	if(peak["slots"] != turf_slots_records(start + 115000))
		turf_slots_fail("115,000 new looks gave [peak["slots"] - start] new slots")
		return
	if(peak["gc_runs"] < 1)
		turf_slots_fail("115,000 new slots and turf_slot_gc never ran")
		return

	// Every look so far is dead after this: all those turfs share one. The dead
	// slots stay until the next GC run frees them, which the 20,000 new looks
	// bring on. Those are on turfs that still had the first look.
	turf_slots_set_looks(turfs, 1, 115000, "shared")
	turf_slots_set_looks(turfs, 115001, 135000)
	var/gc_before = peak["gc_runs"]
	var/list/after = turf_slots_next_sample()
	world.log << "TURF_SLOTS after GC: slots=[after["slots"]] sample_us=[after["sample_us"]] gc_runs=[after["gc_runs"]]"
	if(after["gc_runs"] <= gc_before)
		turf_slots_fail("20,000 new slots after 115,000 dead ones and turf_slot_gc did not run")
		return
	// the first look, one shared look, 20,000 new ones
	if(after["slots"] != start + 20001)
		turf_slots_fail("after the GC there are [after["slots"] - start] slots above the start, not 20001")
		return

	var/stop_error = byond_tracy_stop()
	var/list/status = byond_tracy_status()
	if(stop_error || status["writer_error"] || status["dropped"])
		turf_slots_fail("stop: [stop_error] writer_error=[status["writer_error"]] dropped=[status["dropped"]]")
		return
	world.log << "TURF_SLOTS PASS: [json_encode(status)]"
	del(world)
