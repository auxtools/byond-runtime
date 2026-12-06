// Two real clients are required, or BYOND never dispatches the worker pool.
/world
	fps = 40
	maxx = 20
	maxy = 20
	maxz = 1
	view = 7
	turf = /turf/floor

/turf/floor
	icon = '../../dmeow/test/icons/effects/cut.dmi'

/obj/marker
	icon = '../../dmeow/test/icons/effects/cut.dmi'

/mob/Login()
	..()
	loc = locate(10, 10, 1)
	icon = '../../dmeow/test/icons/effects/cut.dmi'

/world/New()
	..()
	var/result = byond_tracy_init()
	if(result != "SUCCESS")
		world.log << "SENDMAPS FAIL: [result]"
		del(src)
		return
	spawn()
		run_send_maps()

/proc/run_send_maps()
	var/list/markers = list()
	for(var/index in 1 to 100)
		markers += new /obj/marker(locate(5 + index % 10, 5 + round(index / 10), 1))
	world.log << "SENDMAPS WAITING: connect two clients"
	for(var/tick in 1 to 24000)
		if(count_clients() >= 2)
			break
		sleep(world.tick_lag)
	if(count_clients() < 2)
		world.log << "SENDMAPS FAIL: need two clients"
		del(world)
		return
	var/prefix = world.GetConfig("env", "SENDMAPS_OUTPUT")
	if(!prefix)
		prefix = "send_maps"
	for(var/phase in list("before", "capture", "after", "restart"))
		if(phase == "capture" || phase == "restart")
			var/error = byond_tracy_start("[prefix]_[phase].utracy")
			if(error)
				world.log << "SENDMAPS FAIL: [error]"
				del(world)
				return
		var/total_map_cpu = 0
		for(var/tick in 1 to 200)
			for(var/obj/marker/marker as anything in markers)
				marker.color = (tick % 2) ? "#ffaaaa" : "#aaffaa"
				animate(marker, pixel_x = tick % 8, time = world.tick_lag)
			for(var/client/client)
				if(!client.mob)
					continue
				if(tick % 20 == 0)
					client.view = (tick % 40) ? 7 : 8
				client.mob.loc = locate(9 + tick % 3, 10, 1)
				client.mob.dir = (tick % 2) ? NORTH : SOUTH
			var/turf/floor/floor = locate(10, 10, 1)
			floor.color = (tick % 2) ? "#ffffff" : "#dddddd"
			sleep(world.tick_lag)
			total_map_cpu += world.map_cpu
		if(phase == "capture" || phase == "restart")
			byond_tracy_stop()
		world.log << "SENDMAPS [phase]: mean map_cpu=[total_map_cpu / 200], clients=[count_clients()]"
	world.log << "SENDMAPS PASS: [json_encode(byond_tracy_status())]"
	del(world)

/proc/count_clients()
	var/count = 0
	for(var/client/client)
		if(client.mob)
			count++
	return count
