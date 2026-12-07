// byond-memprofile DM shim. See README.md for report fields, limits, and caveats.
// Every census walks the whole heap (seconds on a live world); call deliberately.

#ifndef MEMPROFILE_DLL
#define MEMPROFILE_DLL _memprofile_dll_name()
#endif

/proc/_memprofile_dll_name()
	var/static/cached
	if(!cached)
		cached = world.GetConfig("env", "MEMPROFILE_DLL") || (world.system_type == MS_WINDOWS ? "byond_memprofile.dll" : "./libbyond_memprofile.so")
	return cached

/proc/_memprofile_decode(json)
	return json ? json_decode(json) : null

// Returns "" on success or an error string.
/proc/memprofile_init()
	return call_ext(MEMPROFILE_DLL, "memprofile_init")()

/proc/memprofile_census()
	return call_ext(MEMPROFILE_DLL, "memprofile_census")()

// Pass a row limit or "all" (requires output_path). Defaults to top 500.
/proc/memprofile_lists(row_count_or_all = "", output_path = "")
	return call_ext(MEMPROFILE_DLL, "memprofile_lists")("[row_count_or_all]", "[output_path]")

/proc/memprofile_var_histogram()
	return call_ext(MEMPROFILE_DLL, "memprofile_var_histogram")()

// Shares one baseline with memprofile_diff_json().
/proc/memprofile_diff()
	return call_ext(MEMPROFILE_DLL, "memprofile_diff")()

/proc/memprofile_byond_compat()
	return call_ext(MEMPROFILE_DLL, "memprofile_byond_compat")()

// Structured (*_json and base_sizes) procs return an assoc list with "ok" (and
// "error" on failure). Byte counts and list ids are strings to avoid 32-bit float
// rounding. Passing output_path streams full JSONL to disk and returns a receipt.

/proc/memprofile_census_json(output_path = "")
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_census_json")("[output_path]"))

/proc/memprofile_lists_json(row_count_or_all = "", output_path = "")
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_lists_json")("[row_count_or_all]", "[output_path]"))

/proc/memprofile_var_histogram_json()
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_var_histogram_json")())

/proc/memprofile_diff_json()
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_diff_json")())

/proc/memprofile_byond_compat_json()
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_byond_compat_json")())

/proc/memprofile_base_sizes()
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_base_sizes_json")())

// Returns decoded coverage map (no "ok" envelope), or null before init.
/proc/memprofile_coverage()
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_get_coverage")())

/proc/memprofile_debug()
	return call_ext(MEMPROFILE_DLL, "memprofile_get_debug")()

/proc/memprofile_clear()
	return call_ext(MEMPROFILE_DLL, "memprofile_clear")()

/proc/memprofile_report()
	var/text = memprofile_census()
	if(!text)
		world.log << "=== memprofile: no output (did memprofile_init() succeed?) ==="
		return
	for(var/line in splittext(text, "\n"))
		world.log << line
