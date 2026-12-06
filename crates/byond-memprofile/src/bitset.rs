//! A dense bit array keyed by list id.
//!
//! Several things in this crate need one boolean per list. Written the obvious
//! way that is a `Vec<u32>` or a `Vec<bool>` sized from BYOND's list table -
//! 4 bytes or 1 byte per list against the one bit the question actually needs.
//! On a four-million-list world that is 16 MB or 4 MB against 0.5 MB, and in a
//! 32-bit DreamDaemon the size of the *contiguous* request is what fails first,
//! not the total.
//!
//! # Do not "simplify" this back into a `Vec<bool>`
//!
//! Every user of this type stores a flag whose whole content is one bit -
//! `retained`'s `uniquely_held`, `census`'s `seeded`, and the two frontier sets
//! `owners::resolve_owner_paths` sweeps its search over. A `Vec<bool>` would
//! read identically at every call site and cost eight times the memory, which
//! is exactly the kind of change that lands unnoticed. The `memory_budget` test
//! is what would catch it.
//!
//! The frontier pair is the one caller that reuses a set rather than filling it
//! once - see [`BitSet::clear_all`], which keeps the words so a search over a
//! deeply nested world does not allocate per level.
//!
//! Words are `u32` rather than `u64` on purpose: the density is identical
//! either way, and i686 does a variable-distance 64-bit shift in four or five
//! instructions where it does a 32-bit one in a single instruction. Free speed
//! for no memory, on the one target this crate ships to.

use crate::dense;

/// Bits per word. Changing the word type means changing this with it.
const BITS: usize = u32::BITS as usize;

/// A fixed-length array of bits, allocated fallibly.
///
/// Out-of-range indices read `false` and write nothing rather than panicking -
/// see [`BitSet::get`]. Every caller here is fed list ids taken raw out of a
/// `Value`, so a garbage id that masks to a list tag is a normal input rather
/// than a bug worth aborting a DM export over.
#[derive(Debug, Default)]
pub struct BitSet {
	words: Vec<u32>,
	len: usize,
}

impl BitSet {
	/// `len` clear bits, or why they did not fit.
	///
	/// Fallible for the same reason everything in [`crate::dense`] is: an
	/// allocation failure aborts the process, so one inside a DM export kills
	/// the server this crate was called in to diagnose.
	pub fn try_new(len: usize) -> Result<Self, String> {
		let words = dense::try_filled(len.div_ceil(BITS), 0)?;
		Ok(Self { words, len })
	}

	/// How many bits this holds - the length it was built with, not the rounded
	/// up word count.
	#[must_use]
	pub fn len(&self) -> usize {
		self.len
	}

	/// Whether bit `index` is set. An index at or past [`BitSet::len`] reads
	/// `false`, which is the same answer a never-set bit gives.
	#[must_use]
	pub fn get(&self, index: usize) -> bool {
		if index >= self.len {
			return false;
		}
		self.words[index / BITS] & (1 << (index % BITS)) != 0
	}

	/// Set bit `index`. An index at or past [`BitSet::len`] is dropped.
	pub fn set(&mut self, index: usize) {
		if index >= self.len {
			return;
		}
		self.words[index / BITS] |= 1 << (index % BITS);
	}

	/// Clear every bit, keeping the allocation and the length.
	///
	/// What lets `owners::resolve_owner_paths` run its search on two sets it
	/// swaps between rather than allocating a fresh frontier per level. Reusing
	/// the words is the whole point - a `BitSet::try_new` per level would put
	/// an allocation inside the hot loop, which is what the level-by-level
	/// search exists to avoid.
	pub fn clear_all(&mut self) {
		self.words.fill(0);
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn bits_round_trip_across_word_boundaries() {
		// 70 bits is three words with a partial tail, so this exercises the
		// division and the remainder rather than one word's worth of shifts.
		let mut set = BitSet::try_new(70).expect("seventy bits always fit");
		for i in [0, 31, 32, 63, 64, 69] {
			set.set(i);
		}
		for i in 0..70 {
			assert_eq!(
				set.get(i),
				matches!(i, 0 | 31 | 32 | 63 | 64 | 69),
				"bit {i}"
			);
		}
	}

	#[test]
	fn an_index_past_the_end_reads_false_and_writes_nothing() {
		// List ids arrive as raw `Value.data`, so an id past the table is a
		// normal input. Panicking on one would abort a DM export.
		let mut set = BitSet::try_new(70).expect("seventy bits always fit");
		set.set(70);
		set.set(usize::MAX);
		assert!(!set.get(70));
		assert!(!set.get(usize::MAX));
	}

	#[test]
	fn clearing_keeps_the_length_so_a_reused_set_still_accepts_writes() {
		// The frontier pair in `resolve_owner_paths` swaps and clears these
		// every level. A `clear_all` that reset `len` too would leave the
		// next level's `set` calls silently dropped by the range guard, and
		// the search would stop one level in - with no panic and no failing
		// assertion anywhere.
		let mut set = BitSet::try_new(70).expect("seventy bits always fit");
		set.set(3);
		set.set(64);
		set.clear_all();
		assert_eq!(set.len(), 70);
		assert!((0..70).all(|i| !set.get(i)));
		set.set(69);
		assert!(set.get(69));
	}

	#[test]
	fn an_empty_bitset_is_usable_rather_than_a_special_case() {
		// The degrade path when the allocation fails hands every caller a
		// zero-length set, so reads and writes on one have to be no-ops. That
		// is what makes `census::reserve_dedup` safe to skip.
		let mut set = BitSet::default();
		assert_eq!(set.len(), 0);
		set.set(0);
		assert!(!set.get(0));
	}

	// There is deliberately no "an impossible request reports rather than
	// aborting" test here, unlike in `dense`. It cannot be written: the largest
	// length a `usize` can express is 512 MB of words on a 32-bit target, which
	// a host with memory to spare happily allocates. That density is the point
	// of the type. `dense::try_filled` - which this forwards to - has the
	// deterministic version of that test.

	#[test]
	fn a_bitset_is_an_eighth_of_a_vec_bool_and_a_thirty_second_of_a_vec_u32() {
		// The whole reason this type exists. A `Vec<bool>` reads identically at
		// every call site, so the only thing standing between here and eight
		// times the memory is someone knowing this ratio.
		const LISTS: usize = 4_000_000;
		let set = BitSet::try_new(LISTS).expect("half a megabyte fits");
		let ours = set.words.len() * size_of::<u32>();
		assert_eq!(ours, LISTS / 8);
		assert_eq!(LISTS * size_of::<bool>() / ours, 8);
		assert_eq!(LISTS * size_of::<u32>() / ours, 32);
	}
}
