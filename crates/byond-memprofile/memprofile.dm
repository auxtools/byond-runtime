// byond_memprofile interface
//
// Usage:
//   1. memprofile_init()    - load the extension (once at startup)
//   2. memprofile_census()  - full report: types, lists with owners, var rows
//   3. memprofile_diff()    - what moved since the last census
//
// Every census walks the entire heap, so it takes seconds on a real world.
// This is a diagnostic you call deliberately, not something to put on a timer.
//
// The report is a snapshot of what exists and who holds it, and it is always
// partial. The map, the misc/id array, appearances and running or queued procs
// are never counted. Turf storage, alist storage, the string table and
// suspended proc frames ARE counted, but only where those passes actually ran -
// they need signatures that do not resolve on every build or platform.
//
// So read the footer rather than assuming: "not counted" follows the run, not
// this comment, and footer["storage"] breaks out what each pass charged and
// whether it happened at all.

// The crate builds a .dll on Windows and a lib*.so on Linux - pick the right
// name at call time rather than hardcoding the Windows one.
#define MEMPROFILE_DLL _memprofile_dll_name()

/proc/_memprofile_dll_name()
	// the ./ makes Linux look in the world's folder rather than the system's
	return (world.system_type == MS_WINDOWS) ? "byond_memprofile.dll" : "./libbyond_memprofile.so"

// Resolve every byondcore address. Returns "" on success, an error message on
// failure. Call once at startup before anything else here.
/proc/memprofile_init()
	return call_ext(MEMPROFILE_DLL, "memprofile_init")()

// The whole report: per-typepath instance breakdown, biggest lists with the
// datum var or global that holds each, var-name histogram, and retained size.
/proc/memprofile_census()
	return call_ext(MEMPROFILE_DLL, "memprofile_census")()

// Just the lists, each named by its owner. This is usually the one you want.
// Top 500 by default - a real world can hold millions, so unbounded output
// would either flood the log or fail to allocate.
//
// Pass a number to see more. Without a file path that is quietly cut to 25,000
// rows, because the whole report still has to come back as one string DM can
// hold - so a bigger number is not an error, it just does not get you more.
// Pass a path and your count is honoured as written.
//
// Pass "all" plus a path to dump every list to a file - that combination is the
// only way to see everything, since returning millions of rows through
// call_ext() is exactly what used to crash the server. "all" with no path is
// the one form that refuses outright rather than being cut down.
//
// A dump comes out in list-number order rather than biggest-first: ranking
// millions of rows means holding millions of rows, which is the allocation the
// file route exists to avoid. Sort it afterwards. Anything capped - which is
// every returned report, and any file written with a row count under 65,536 -
// is still biggest-first.
//
// Example output:
//   lists: 41822 live, 12.40 MB
//   	/datum/controller/subsystem/machines::processing_machines  4812 elems  38.60 KB
//   	GLOB.clients                                                 47 elems     400 B
//   	/datum/reagents::reagent_list -> [3] -> assoc["cached"]     1024 elems   8.20 KB
//   	... 41819 more lists
//
// Examples:
//   memprofile_lists()                              // top 500, returned
//   memprofile_lists(2000)                          // top 2000, returned
//   memprofile_lists(, "data/lists.txt")            // top 500, written to a file
//   memprofile_lists("all", "data/lists.txt")       // everything, written to a file
/proc/memprofile_lists(row_count_or_all, output_path)
	// Both unset is the only case with no path to pass at all - anything else
	// has to reach the extension so the path (or the caller's explicit count)
	// is not silently dropped on the floor. DM interpolates a null
	// row_count_or_all to "", which the extension already treats as "no count
	// given".
	if(isnull(row_count_or_all) && isnull(output_path))
		return call_ext(MEMPROFILE_DLL, "memprofile_lists")()
	if(isnull(output_path))
		return call_ext(MEMPROFILE_DLL, "memprofile_lists")("[row_count_or_all]")
	return call_ext(MEMPROFILE_DLL, "memprofile_lists")("[row_count_or_all]", output_path)

// Which var names cost the most. A var row exists only where a var is set away
// from its type default, at 16 bytes each - so a var on /atom set on every atom
// is a concrete thing to go delete.
/proc/memprofile_var_histogram()
	return call_ext(MEMPROFILE_DLL, "memprofile_var_histogram")()

// What changed since the previous call. The first call just records a baseline.
// Round start vs round end is what actually finds a leak; absolute numbers
// rarely are.
//
// This and memprofile_diff_json() share one baseline: whichever you call first
// consumes it and stores a fresh one, so calling both in a row leaves the second
// with a census seconds old and nothing to report. Pick one, or call
// memprofile_clear() between them.
/proc/memprofile_diff()
	return call_ext(MEMPROFILE_DLL, "memprofile_diff")()

// This tool's `objects` section next to BYOND's own GetServerMemUsage output.
// The rows must match. If they don't, this tool is missing a table - which is
// why this export exists, since a missed table otherwise looks identical to a
// correct scan.
//
// Five rows always, plus a sixth for alists on a world holding any. BYOND omits
// that row when the count is zero and so does this, so two five-row reports are
// agreement rather than a gap.
/proc/memprofile_byond_compat()
	return call_ext(MEMPROFILE_DLL, "memprofile_byond_compat")()

// ---------------------------------------------------------------------------
// Structured reports
//
// Everything above returns text written for a human reading world.log. The
// procs below return the same numbers as decoded assoc lists, for code that has
// to act on them rather than read them.
//
// Every one of them decodes to a list with an "ok" key. On failure "ok" is
// FALSE and "error" says why - unlike the text procs, you never get back
// something json_decode() cannot read.
//
// TWO THINGS TO KNOW ABOUT THE NUMBERS:
//
//   1. Byte counts and list ids come back as TEXT, not numbers. BYOND numbers
//      are only exact up to about 16 million, and a rounded list id names a
//      different list. Run text2num() when you need arithmetic, and above 16
//      million treat them as labels - the text is exact, a number would not be.
//   2. A report handed back here is capped at the top 40 rows per section.
//      Pass a file path to get everything instead.
//
// A path argument writes JSON Lines: the first line is the totals, every line
// after it is one row tagged with a "row" key. That is what makes a full census
// readable at all - a real world's is hundreds of megabytes, and no reader can
// take the first field out of one giant object without holding all of it.

// Decode a structured report, or null if the extension returned nothing.
/proc/_memprofile_decode(json)
	if(!json)
		return null
	return json_decode(json)

// The full census, structured. Keys: "total_instances", "total_self_bytes",
// "types_total", "types", "lists_total", "list_bytes", "orphan_lists",
// "unwalked_lists", "skipped", "groups_total", "list_references", "lists", "var_rows_total",
// "var_bytes", "vars_total", "vars", "retained", "footer", plus a
// "*_truncated" flag beside each row array.
//
// "unwalked_lists" counts only the lists something was wrong with. "skipped"
// breaks every list down by what the walk did with it - "walked", "empty",
// "no_vector", "length_absurd", "over_capacity" - and "empty" is normally the
// bulk of a world, which is why it is not in "unwalked_lists".
//
// "footer" is the honesty section - what this run left out, where an orphan can
// hide, and a "storage" array with one row per storage class it charged. Each
// storage row carries "label", "bytes", "count" and "walked"; bytes and count
// are both zero when "walked" is FALSE, which is a different statement from
// walking and finding nothing.
//
// With a path it streams the whole census to that file instead and returns a
// receipt: "wrote", "rows", "total" and "truncated". Check "truncated" - a row
// count you passed yourself is still honoured when writing to a file, so a dump
// can be short, and a short file otherwise looks exactly like a complete one.
// Its list rows come out in list-number order, for the reason spelled out on
// memprofile_lists() above; type and var rows are still biggest-first.
//
//   memprofile_census_json()                       // top 40 per section
//   memprofile_census_json("data/census.jsonl")    // everything, to a file
// The whole census, structured. Comes back with "ok" = TRUE and every section.
//
// One shape to expect on a big world: if the extension could not fit the
// ownership graph in memory it still answers "ok" = TRUE, adds an
// "owners_unavailable" key saying why, and *leaves out* "lists", "retained" and
// the four attribution counts rather than sending zeroes - a zero there would
// read as "no list has an owner", which is a claim, not a gap. Check for that
// key before iterating census["lists"].
/proc/memprofile_census_json(output_path)
	if(isnull(output_path))
		return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_census_json")())
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_census_json")(output_path))

// Just the lists, structured. Same arguments as memprofile_lists(), except the
// no-file ceiling is 8,000 rows rather than 25,000 - a JSON row is about three
// times the size of a printed one, and both limits exist to bound the same
// string to the same number of bytes. Row ordering follows the same rule too: a
// dump is in list-number order, a capped report is biggest-first.
//
// Each row carries "list_id", "owner" (the rendered ownership chain),
// "owner_site" (one of "var", "global", "list_index", "list_assoc",
// "client_slot", "alist_value", "proc_slot", "vis_vector", "orphan"), "length",
// "allocated", "ref_count", "assoc_nodes", "bytes", "capacity_sane" and
// "walk_status" (one of "walked", "empty", "no_vector", "length_absurd",
// "over_capacity" - only the last three mean anything is wrong).
//
// Alongside "lists" it returns "list_groups": the same lists rolled up by the
// type var holding them, computed over the whole world rather than over the
// capped page above. Each group row carries "typepath", "var", "lists" (rolled
// up, nested lists included), "direct_lists" (how many instances hold one),
// "elements", "assoc_nodes" and "bytes". There is no joined "owner" field on
// these - build "[row["typepath"]]::[row["var"]]" if you want one. "unattributed"
// says what could not be charged to any group row - "shared_bytes",
// "global_bytes", "alist_bytes", "orphan_bytes", "deep_bytes" and their sum
// "unattributed_bytes".
//
// "proc_slot" is a last-resort label: suspended proc frames are walked after
// everything else, so a list only reads as one when no var, global or list
// holds it too. "vis_vector" is an atom's or image's vis_contents/vis_locs,
// which are flat Value arrays rather than lists.
//
//   memprofile_lists_json()                            // top 500
//   memprofile_lists_json(2000)                        // top 2000
//   memprofile_lists_json("all", "data/lists.jsonl")   // everything, to a file
/proc/memprofile_lists_json(row_count_or_all, output_path)
	if(isnull(row_count_or_all) && isnull(output_path))
		return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_lists_json")())
	if(isnull(output_path))
		return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_lists_json")("[row_count_or_all]"))
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_lists_json")("[row_count_or_all]", output_path))

// Which var names cost the most rows, structured. Rows carry "name", "count"
// and "bytes".
/proc/memprofile_var_histogram_json()
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_var_histogram_json")())

// What moved since the previous call, structured. Rows carry "typepath",
// "count_before", "count_after", "count_change", "bytes_before", "bytes_after"
// and "bytes_change".
//
// With nothing to compare against - the first call, or the first after
// memprofile_clear() - "no_baseline" is TRUE and every number is zero. Call
// again to see real movement.
//
// Shares one baseline with memprofile_diff(); see the note there.
/proc/memprofile_diff_json()
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_diff_json")())

// This tool's "objects" rows, structured, under "memprofile". BYOND's own
// report stays raw text under "byond_raw" - this export exists to diff against
// that text, so parsing it would only add a second thing to get wrong.
// "byond_available" is FALSE where BYOND's report symbols did not resolve,
// which is always the case off Windows.
/proc/memprofile_byond_compat_json()
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_byond_compat_json")())

// What one row of each kind costs, so a byte column is legible without
// hardcoding this crate's constants on your side. Rows carry "label", "bytes"
// and an optional "note".
//
// "bytes" here is a real number, not one of the exact strings above - every
// value is a compile-time constant under two thousand, so there is nothing for
// a float to lose.
//
// Read the notes. A base size is a floor: most kinds are charged this plus a
// var block or an assoc tree, and /client is charged this plus buffers the walk
// does not follow at all. /client is also the only entry that moves between
// builds (516.1684 grew the struct by eight bytes), which is the reason this is
// an export rather than a table you copy.
//
// Static per-init like the coverage report - call it once and keep it.
/proc/memprofile_base_sizes()
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_base_sizes_json")())

// Returns the decoded coverage report describing which tables this build
// supports: an assoc list with "build", "complete", "scanned",
// "forward_validated", "fallback" and "unavailable" keys. On a build with only
// partial support, "complete" is FALSE and "unavailable" lists the skipped
// tables - any total is missing those. Returns null before init.
//
// Predates the "ok"/"kind" envelope the procs above use and keeps its own shape.
/proc/memprofile_coverage()
	return _memprofile_decode(call_ext(MEMPROFILE_DLL, "memprofile_get_coverage")())

// Recent debug lines from the extension; clears the buffer.
/proc/memprofile_debug()
	return call_ext(MEMPROFILE_DLL, "memprofile_get_debug")()

// Forget the diff baseline and the debug buffer.
/proc/memprofile_clear()
	return call_ext(MEMPROFILE_DLL, "memprofile_clear")()

// Print a census to world.log, one line at a time so the log stays readable.
/proc/memprofile_report()
	var/text = memprofile_census()
	if(!text)
		world.log << "=== memprofile: no output (did memprofile_init() succeed?) ==="
		return
	for(var/line in splittext(text, "\n"))
		world.log << line
