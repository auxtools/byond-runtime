// byond-tracy DM shim. See README.md for details.
// Define BYOND_TRACY_DLL before including to target another library (e.g. dmeow).
// Do not load standalone alongside dmeow built with its tracy feature.

#ifndef BYOND_TRACY_DLL
#define BYOND_TRACY_DLL _byond_tracy_dll_name()
#endif

/proc/_byond_tracy_dll_name()
	var/static/cached
	if(!cached)
		cached = world.GetConfig("env", "BYOND_TRACY_DLL") || (world.system_type == MS_WINDOWS ? "byond_tracy.dll" : "./libbyond_tracy.so")
	return cached

// Returns "SUCCESS" or an error. Not needed when linked into dmeow.
/proc/byond_tracy_init()
	return call_ext(BYOND_TRACY_DLL, "auxtools_init")()

// All remaining procs return "" on success or an error string (except status).

/proc/byond_tracy_start(path = "", ring_mib = "", split_mib = "")
	return call_ext(BYOND_TRACY_DLL, "byond_tracy_start")("[path]", "[ring_mib]", "[split_mib]")

/proc/byond_tracy_flush()
	return call_ext(BYOND_TRACY_DLL, "byond_tracy_flush")()

/proc/byond_tracy_move(path)
	return call_ext(BYOND_TRACY_DLL, "byond_tracy_move")("[path]")

/proc/byond_tracy_stop()
	return call_ext(BYOND_TRACY_DLL, "byond_tracy_stop")()

/proc/byond_tracy_plot(name, value)
	return call_ext(BYOND_TRACY_DLL, "byond_tracy_plot")("[name]", "[value]")

// format: "number", "memory", or "percentage". color: 0xRRGGBB (0 = auto).
/proc/byond_tracy_plot_config(name, format = "number", steps = 0, fill = 1, color = 0)
	return call_ext(BYOND_TRACY_DLL, "byond_tracy_plot_config")("[name]", "[format]", "[steps]", "[fill]", "[color]")

/proc/byond_tracy_section(category, text)
	return call_ext(BYOND_TRACY_DLL, "byond_tracy_section")("[category]", "[text]")

/proc/byond_tracy_section_end(category)
	return call_ext(BYOND_TRACY_DLL, "byond_tracy_section_end")("[category]")

/proc/byond_tracy_status()
	return json_decode(call_ext(BYOND_TRACY_DLL, "byond_tracy_status")())
