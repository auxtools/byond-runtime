//! Fallible allocation for the census's dense, list-id-keyed arrays.
//!
//! Every array in the post-walk pipeline is sized from BYOND's list table
//! count, which on a long-running SS13 world is millions of entries. `push`,
//! `resize` and `collect` all abort the process when the allocator says no,
//! whatever the panic setting - so the tool called in to diagnose a memory
//! problem would kill the server instead. These
//! wrappers turn that into a `String` the DM caller can read.

/// The message every failure here produces. Reports what was asked for rather
/// than what was left, because the allocator does not tell us the latter and a
/// guess would read as a measurement.
fn out_of_memory(len: usize, element_bytes: usize) -> String {
	let mib = len.saturating_mul(element_bytes) / (1 << 20);
	format!("out of memory: {len} slots x {element_bytes} bytes = {mib} MB")
}

/// `Vec::reserve_exact` that reports instead of aborting.
pub fn try_reserve_into<T>(target: &mut Vec<T>, len: usize) -> Result<(), String> {
	target
		.try_reserve_exact(len)
		.map_err(|_| out_of_memory(len, size_of::<T>()))
}

/// A `vec![value; len]` that reports instead of aborting.
///
/// `resize` after an exact reservation cannot reallocate, so the fallibility is
/// real rather than decorative.
pub fn try_filled(len: usize, value: u32) -> Result<Vec<u32>, String> {
	let mut out = Vec::new();
	try_reserve_into(&mut out, len)?;
	out.resize(len, value);
	Ok(out)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_reasonable_request_is_filled() {
		let v = try_filled(8, 7).expect("eight slots always fit");
		assert_eq!(v, vec![7u32; 8]);
		assert_eq!(
			v.capacity(),
			8,
			"an exact reservation, not a doubling ladder"
		);
	}

	#[test]
	fn an_impossible_request_reports_rather_than_aborting() {
		// `usize::MAX` overflows the byte count before any allocator is asked,
		// so this is deterministic on every target rather than a real OOM.
		let err = try_filled(usize::MAX, 0).expect_err("cannot fit in the address space");
		assert!(err.starts_with("out of memory"), "got {err}");
	}
}
