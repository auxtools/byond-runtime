//! Shared BYOND heap access for the tools that walk it.
//!
//! Everything here was `datum_refscanner`'s private core until a second
//! consumer (`byond_memprofile`) needed the same 1200 lines of resolution
//! safety - the coverage lattice, the runtime layout guard, the per-unit
//! forward validators, the pinned fallbacks. Two copies of that would have
//! silently diverged on the next build bump, and `datum_refscanner` is a
//! `cdylib`, so nothing could depend on it directly.
//!
//! What lives here is everything that describes *BYOND*, not what any one tool
//! wants to do with it:
//!
//! - [`raw_types`] - `#[repr(C)]` mirrors of the heap structs
//! - [`symbols`] - runtime address resolution over `byond_scan`'s catalog
//! - [`globals`] - accessors over the resolved addresses, plus the
//!   version-bound struct-field offsets
//! - [`resolve`] - string and typepath lookups against the live tables
//! - [`logging`] - the shared debug ring buffer behind [`debug_line!`]
//!
//! Output shapes and traversal policy stay in the consumers.

#![allow(unsafe_op_in_unsafe_fn, clippy::too_many_arguments)]

/// Push one line into the debug ring buffer, `format!`-style.
///
/// Exported so both consumer crates share one buffer implementation. The line
/// is prefixed with whatever [`logging::set_target`] was called with, so
/// `refscanner_get_debug`'s output shape is unchanged by the move here.
#[macro_export]
macro_rules! debug_line {
	($($argument:tt)*) => {
		$crate::logging::debug(format_args!($($argument)*))
	};
}

pub mod globals;
pub mod logging;
pub mod raw_types;
pub mod resolve;
pub mod symbols;
pub mod walk;

/// The synthetic heap the walk tests run against. Behind a feature so
/// `datum_refscanner` can point its own scanner at the same fixture - it is a
/// separate crate, so `#[cfg(test)]` alone would not reach it. Never enabled in
/// a shipping cdylib: it is a dev-dependency feature, and resolver 3 keeps
/// those out of normal builds.
#[cfg(any(test, feature = "test-heap"))]
pub mod test_heap;
