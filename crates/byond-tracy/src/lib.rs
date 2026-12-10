//! A proc-level profiler for BYOND on top of auxtools.
//!
//! Interpreted procs get a zone from a detour on `exec_proc`, dmeow's JIT'd
//! procs from [`native_enter`] and [`native_exit`], which dmeow's call wrapper
//! calls around each compiled body, and each tick from `server_tick` and
//! `send_maps`. It replaces the C byond-tracy
//! (<https://github.com/spacestation13/byond-tracy>).
//!
//! Loaded standalone it initializes through auxtools' `auxtools_init`, or
//! through `init` when it stands in for the C byond-tracy's `prof.dll`.
//! Linked into dmeow it rides dmeow's. Never both in one process.

mod capture;
mod clock;
mod external;
#[cfg(test)]
mod fixture;
mod format;
mod install;
mod plots;
#[cfg(feature = "prof-compat")]
mod prof_compat;
mod sections;
mod split;
mod test_exports;
#[cfg(test)]
mod tests;
#[cfg(target_os = "linux")]
mod turf_slots;
mod workers;
mod writer;
mod zones;

use auxtools::{Byond, init, shutdown};
pub use capture::note_linked_into_dmeow;
pub use format::{PLOT_FILL, PLOT_STEPS, PlotFormat, Severity};
pub use plots::{plot, plot_config};
pub use sections::{section, section_end};
pub use workers::{ProcCompileZone, Stage, StageZone, message, register_thread};
pub use zones::{
	CompileZone, is_recording, native_enter, native_exit, note_deopt, recordings_begun,
};

// World, not library: auxtools runs every library init before any world one,
// and patching `exec_proc` rewrites the bytes dmeow's own library init scans
// for. Installed first, dmeow could not find `exec_proc` and left the JIT off.
// A later world init finds the detours already in and does nothing.
#[init(world)]
fn byond_tracy_init(_: Byond) -> Result<(), String> {
	install::install().map_err(|err| format!("byond_tracy: {err}"))?;
	workers::mark_game_thread();
	Ok(())
}

// Also runs on a world reboot, which is the last chance to finish the file.
#[shutdown(world)]
fn byond_tracy_finish_capture(_: Byond) {
	capture::shutdown();
}

#[shutdown(library)]
fn byond_tracy_shutdown(_: Byond) {
	install::uninstall();
}
