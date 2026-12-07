#![allow(unsafe_op_in_unsafe_fn, clippy::too_many_arguments)]

// The heap walk, symbol resolution, raw struct types and the debug buffer all
// live in `byond_heap` now - `byond_memprofile` needs the same 1200 lines of
// resolution safety, and a second copy would have drifted on the next build
// bump. What stays here is the erasure hook and this crate's output contract
// with `refscanner.dm`.
use byond_heap::{debug_line, logging, symbols};

mod hook;
mod ignore;
mod output;
mod resolve;
mod scanner;

use std::{
	cell::RefCell,
	ffi::{CStr, CString},
	os::raw::{c_char, c_int},
	sync::atomic::Ordering,
};

// ---------- DM FFI helpers -------------------------------------------------

static EMPTY: c_char = 0;

thread_local! {
	static RETURN_BUF: RefCell<CString> = RefCell::new(CString::default());
}

fn byond_return(s: Option<String>) -> *const c_char {
	match s {
		None => &EMPTY,
		Some(s) => RETURN_BUF.with(|cell| {
			let cs = CString::new(s).unwrap_or_default();
			*cell.borrow_mut() = cs;
			cell.borrow().as_ptr()
		}),
	}
}

// ---------- DM exports -----------------------------------------------------

// call_ext("datum_refscanner.dll", "refscanner_init")()
// Returns empty string on success, error message on failure.
#[unsafe(no_mangle)]
pub extern "C" fn refscanner_init(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	let err: Option<String> = hook::install_hook().err();
	if let Some(err) = &err {
		debug_line!("init failed: {err}");
	} else {
		debug_line!("init ok");
	}
	byond_return(err)
}

// call_ext("datum_refscanner.dll", "refscanner_arm")()
// Arms one expensive scan. The hook disarms itself as soon as the next erasure
// runs.
#[unsafe(no_mangle)]
pub extern "C" fn refscanner_arm(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	hook::SCAN_ARMED.store(true, Ordering::SeqCst);
	debug_line!("one-shot scan armed");
	&EMPTY
}

// call_ext("datum_refscanner.dll", "refscanner_scan_now")("\ref[thing]")
// Scans for everything holding `thing` right now, without deleting it, into
// the same buffer the arm path fills. Use this before a del() rather than
// arm(): any other erase can take the arm first (every ordinary free goes
// through erase_ref), and by the time an obj or mob's own erase runs, BYOND has
// already deleted its contents. Returns "" or why it did not scan.
#[unsafe(no_mangle)]
pub extern "C" fn refscanner_scan_now(argc: c_int, argv: *const *const c_char) -> *const c_char {
	let Some(text) = first_arg(argc, argv) else {
		return byond_return(Some("expected one argument, a \\ref".to_string()));
	};
	let Some((tag, data)) = parse_ref(&text) else {
		return byond_return(Some(format!("{text:?} is not a \\ref")));
	};
	if !symbols::is_resolved() {
		return byond_return(Some("refscanner_init has not succeeded".to_string()));
	}
	unsafe { hook::scan_now(tag, data) };
	&EMPTY
}

fn first_arg(argc: c_int, argv: *const *const c_char) -> Option<String> {
	if argc < 1 {
		return None;
	}
	Some(
		unsafe { CStr::from_ptr(*argv) }
			.to_string_lossy()
			.into_owned(),
	)
}

/// `"\ref[thing]"` is `[0x300003f]`: the Value tag in the top byte, the id
/// under it.
fn parse_ref(text: &str) -> Option<(u32, u32)> {
	let hex = text.strip_prefix("[0x")?.strip_suffix(']')?;
	let value = u32::from_str_radix(hex, 16).ok()?;
	Some((value >> 24, value & 0x00FF_FFFF))
}

// call_ext("datum_refscanner.dll", "refscanner_disarm")()
#[unsafe(no_mangle)]
pub extern "C" fn refscanner_disarm(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	hook::SCAN_ARMED.store(false, Ordering::SeqCst);
	debug_line!("scan disarmed");
	&EMPTY
}

// call_ext("datum_refscanner.dll", "refscanner_get_findings")()
// Returns one line per finding. Clears the buffer after reading. See
// output::format_text for the line shapes. When the running build only supports
// a partial scan, a `#`-prefixed notice line is prepended (see
// refscanner_get_coverage for the machine-readable version). Rows the ignore
// rules hid get a notice line too, so an empty report cannot be mistaken for
// "nothing holds it".
#[unsafe(no_mangle)]
pub extern "C" fn refscanner_get_findings(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	let results = take_results();
	if results.is_empty() && results.hidden_rows == 0 {
		return byond_return(None);
	}
	let rows = unsafe { resolve::resolve_all_live(&results) };
	byond_return(Some(
		incomplete_notice() + &hidden_notice(results.hidden_rows) + &output::format_text(&rows),
	))
}

fn take_results() -> hook::StoredResults {
	std::mem::take(&mut *hook::RESULTS.lock())
}

fn hidden_notice(rows: usize) -> String {
	if rows == 0 {
		return String::new();
	}
	format!("# {rows} row(s) hidden by ignore rules\n")
}

// call_ext("datum_refscanner.dll",
// "refscanner_set_ignore")("/datum/foo\nGLOB.bar") Replaces the ignore rules,
// one per line: `/type`, `/type.var`, `GLOB.name`, `/proc/name` or
// `/proc/name.field`. Returns "" or `line N: why`, and a bad line keeps the old
// rules. An empty string clears them. Survives refscanner_clear, since rules
// are settings and not results.
#[unsafe(no_mangle)]
pub extern "C" fn refscanner_set_ignore(argc: c_int, argv: *const *const c_char) -> *const c_char {
	let text = first_arg(argc, argv).unwrap_or_default();
	byond_return(ignore::set_rules(&text).err())
}

// call_ext("datum_refscanner.dll", "refscanner_get_hidden_count")()
// How many rows the ignore rules hid from the findings buffered right now, as
// text. Does not drain the buffer. Read it before refscanner_get_findings or
// refscanner_get_findings_json, which reset it along with the rows.
#[unsafe(no_mangle)]
pub extern "C" fn refscanner_get_hidden_count(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	byond_return(Some(hook::RESULTS.lock().hidden_rows.to_string()))
}

// Header line prepended to text findings when the scan was partial. Empty
// string when the scan covered everything (or before init). The JSON findings
// path is left untouched - callers read coverage there via
// refscanner_get_coverage.
fn incomplete_notice() -> String {
	let unavailable = symbols::unavailable_labels();
	if unavailable.is_empty() {
		return String::new();
	}
	format!(
		"# scan incomplete - tables unavailable on this build: {} (call refscanner_get_coverage \
		 for details)\n",
		unavailable.join(", ")
	)
}

// call_ext("datum_refscanner.dll", "refscanner_get_debug")()
// Returns recent debug lines and clears the debug buffer.
#[unsafe(no_mangle)]
pub extern "C" fn refscanner_get_debug(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	byond_return(logging::drain())
}

// call_ext("datum_refscanner.dll", "refscanner_get_findings_json")()
// Returns a JSON array of finding objects. Clears the buffer. See
// output::format_json for the exact shape of each holder_kind (this is the
// contract refscanner.dm:_refscanner_fmt_entry parses).
#[unsafe(no_mangle)]
pub extern "C" fn refscanner_get_findings_json(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	let results = take_results();
	if results.is_empty() {
		return byond_return(None);
	}
	let rows = unsafe { resolve::resolve_all_live(&results) };
	byond_return(Some(output::format_json(&rows)))
}

// call_ext("datum_refscanner.dll", "refscanner_get_coverage")()
// Returns a JSON object describing which tables this build supports:
//   {"build":N,"complete":bool,"scanned":[...],"forward_validated":[...],
//    "fallback":[...],"unavailable":[...]}
// Static per-init - identical across every scan, so callers read it once. An
// empty return means init hasn't succeeded yet. This is the machine-readable
// counterpart to the `#` notice line in refscanner_get_findings; the findings
// JSON array itself is left as a bare array (unchanged contract).
#[unsafe(no_mangle)]
pub extern "C" fn refscanner_get_coverage(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	byond_return(symbols::coverage_json())
}

// call_ext("datum_refscanner.dll", "refscanner_clear")()
#[unsafe(no_mangle)]
pub extern "C" fn refscanner_clear(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	hook::SCAN_ARMED.store(false, Ordering::SeqCst);
	*hook::RESULTS.lock() = hook::StoredResults::default();
	logging::clear();
	debug_line!("buffers cleared");
	&EMPTY
}
