// Gives map sending something to send, with clients connected, then checks
// byond-speedups' map patches from their stats. The headless world in ../ has
// no client, so none of the patched map code runs there.
//
// A 31x15 map and a view of 5, so objs can leave and enter view. About 200
// objs, most of them still, and every tick a few of them each change one of
// the things a client is sent: loc, dir, alpha, pixel_x, bounds, step_x,
// vis_contents, particles. Some leave view, some are deleted, some made.
//
// SPEEDUPS_MAP_CLIENTS is how many logins to wait for (default 1). With two,
// BYOND sends from its map worker threads, the only way message pools get
// built at all. SPEEDUPS_MAP_MODE is the mode all five patches run in.

#define SEND_TICKS 200
#define STILL_OBJS 180

/world
	maxx = 31
	maxy = 15
	maxz = 1
	view = 5
	fps = 20
	mob = /mob/player

/obj/thing
	maptext = "x"

/obj/thing/mover/proc/act(tick)
	return

/obj/thing/mover/walker/act(tick)
	step(src, pick(NORTH, SOUTH, EAST, WEST))

/obj/thing/mover/turner/act(tick)
	dir = turn(dir, 90)

/obj/thing/mover/fader/act(tick)
	alpha = alpha == 255 ? 128 : 255

/obj/thing/mover/shifter/act(tick)
	pixel_x = (pixel_x + 4) % 32

/obj/thing/mover/bounder/act(tick)
	bound_width = bound_width == 32 ? 16 : 32

/obj/thing/mover/stepper/act(tick)
	step_x = (step_x + 2) % 16

/obj/thing/mover/holder
	var/obj/thing/held

/obj/thing/mover/holder/act(tick)
	if(!held)
		held = new /obj/thing
	if(held in vis_contents)
		vis_contents -= held
	else
		vis_contents += held

/obj/thing/mover/sparkler/act(tick)
	particles = particles ? null : new /particles

// out of view and back, every 10 ticks
/obj/thing/mover/leaver/act(tick)
	if(tick % 10)
		return
	x = x > 15 ? x - 12 : x + 12

/mob/player/Login()
	..()
	loc = locate(8, 8, 1)
	var/static/logins = 0
	logins++
	world.log << "MAP_TEST login [logins] ([key])"

/proc/speedups_dll()
	return world.GetConfig("env", "BYOND_SPEEDUPS_DLL") || "./libbyond_speedups.so"

/proc/map_stat(stats, key)
	for(var/pair in splittext(stats, " "))
		var/list/parts = splittext(pair, "=")
		if(parts[1] == key)
			return text2num(parts[2])
	return null

/proc/map_expect(condition, message)
	if(condition)
		return 0
	world.log << "MAP_TEST_FAILED: [message]"
	return 1

/proc/connected_clients()
	. = 0
	for(var/client/C)
		.++

/proc/random_turf()
	return locate(rand(1, 20), rand(1, 15), 1)

/world/New()
	..()
	var/init = call_ext(speedups_dll(), "byond_speedups_init")()
	if(init != "SUCCESS")
		world.log << "MAP_TEST byond_speedups_init failed: [init]"
		world.log << "MAP_TEST_RESULT: FAIL"
		shutdown()
		return
	spawn(0)
		run_map_test()

/proc/run_map_test()
	var/wanted = text2num(world.GetConfig("env", "SPEEDUPS_MAP_CLIENTS") || "1")
	var/mode = world.GetConfig("env", "SPEEDUPS_MAP_MODE") || "on"
	for(var/i in 1 to STILL_OBJS)
		new /obj/thing(random_turf())
	var/list/movers = list()
	for(var/kind in typesof(/obj/thing/mover) - /obj/thing/mover)
		for(var/i in 1 to 3)
			movers += new kind(random_turf())
	world.log << "MAP_TEST waiting for [wanted] clients"
	while(connected_clients() < wanted)
		sleep(world.tick_lag)
	world.log << "MAP_TEST sending"
	var/list/made = list()
	for(var/tick in 1 to SEND_TICKS)
		for(var/obj/thing/mover/M as anything in movers)
			M.act(tick)
		if(tick % 5 == 0)
			made += new /obj/thing(random_turf())
		if(tick % 7 == 0 && length(made))
			var/obj/gone = made[1]
			made.Cut(1, 2)
			del(gone)
		sleep(world.tick_lag)

	var/stats = call_ext(speedups_dll(), "byond_speedups_stats")()
	var/clients = connected_clients()
	world.log << "MAP_TEST_MODE: [mode], [clients] of [wanted] clients still connected"
	world.log << "MAP_TEST_STATS: [stats]"
	var/failures = map_expect(clients == wanted, "a client dropped")
	var/list/patches = list("map_seen_sweep", "map_unchanged_check", "map_walk_starts", "map_turf_prefetch", "map_message_pool_reuse")
	for(var/patch in patches)
		failures += map_expect(map_stat(stats, patch) == (mode == "off" ? 0 : 1), "[patch] installed is not right for [mode]")
	if(mode == "check")
		for(var/patch in patches)
			failures += map_expect(map_stat(stats, "[patch]_mismatched") == 0, "[patch] mismatched")
		failures += map_expect(map_stat(stats, "map_seen_sweep_checked") > 0, "no seen sweep was checked")
		failures += map_expect(map_stat(stats, "map_unchanged_check_unchanged") > 0, "no unchanged atom was checked")
		failures += map_expect(map_stat(stats, "map_walk_starts_late") > 0, "no walk started late")
		failures += map_expect(map_stat(stats, "map_turf_prefetch_followed") > 0, "no turf call followed the one before")
		if(wanted > 1)
			// the pool keep runs on the game thread, so it has no worker count
			for(var/patch in patches - "map_message_pool_reuse")
				failures += map_expect(map_stat(stats, "[patch]_worker_checks") > 0, "[patch] never ran on a map worker thread")
			failures += map_expect(map_stat(stats, "map_message_pool_reuse_checked") > 0, "no message pool was kept")
	if(mode != "off" && wanted > 1)
		failures += map_expect(map_stat(stats, "map_message_pool_reuse_reused") > 0, "no message pool was reused")
	world.log << "MAP_TEST_RESULT: [failures ? "FAIL [failures]" : "PASS"]"
	shutdown()
