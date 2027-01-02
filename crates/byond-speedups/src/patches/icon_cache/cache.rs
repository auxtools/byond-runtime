// SPDX-License-Identifier: MPL-2.0

//! O(1) byte-budgeted LRU cache mapping BYOND resource IDs to cached `DMIcon*`
//! handles.

use rustc_hash::FxHashMap;

const NONE: u32 = u32::MAX;

struct Node {
	rsrc_id: u32,
	dmicon: usize,
	bytes: usize,
	prev: u32,
	next: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InsertOutcome {
	TooLarge,
	Inserted { evicted: usize },
}

/// Byte-budgeted O(1) LRU cache for decoded `DMIcon` pointers.
///
/// Stores opaque pointer addresses (`usize`) and invokes the caller's eviction
/// callback whenever a handle leaves the cache so LRU mechanics can be unit
/// tested without live BYOND allocations.
pub(super) struct DecodedIconCache {
	map: FxHashMap<u32, u32>,
	nodes: Vec<Option<Node>>,
	free: Vec<u32>,
	head: u32,
	tail: u32,
	used_bytes: usize,
	budget_bytes: usize,
	peak_bytes: usize,
}

impl DecodedIconCache {
	pub fn new(budget_bytes: usize) -> Self {
		Self {
			map: FxHashMap::default(),
			nodes: Vec::new(),
			free: Vec::new(),
			head: NONE,
			tail: NONE,
			used_bytes: 0,
			budget_bytes,
			peak_bytes: 0,
		}
	}

	#[inline]
	pub fn len(&self) -> usize {
		self.map.len()
	}

	#[inline]
	pub fn used_bytes(&self) -> usize {
		self.used_bytes
	}

	#[inline]
	pub fn peak_bytes(&self) -> usize {
		self.peak_bytes
	}

	#[inline]
	pub fn contains(&self, rsrc_id: u32) -> bool {
		self.map.contains_key(&rsrc_id)
	}

	/// Looks up `rsrc_id` in O(1), moves it to the MRU head, and returns its
	/// `DMIcon*` address.
	pub fn get(&mut self, rsrc_id: u32) -> Option<usize> {
		let idx = *self.map.get(&rsrc_id)?;
		let dmicon = self.nodes[idx as usize].as_ref()?.dmicon;
		self.move_to_head(idx);
		Some(dmicon)
	}

	/// Inserts `(rsrc_id, dmicon, bytes)`, evicting least-recently-used tail
	/// entries until `used_bytes <= budget_bytes`.
	///
	/// Calls `on_evict` with every replaced or evicted `DMIcon*` address.
	/// Rejects zero-sized entries and entries larger than `budget_bytes`
	/// without disturbing existing cache contents.
	pub fn insert(
		&mut self,
		rsrc_id: u32,
		dmicon: usize,
		bytes: usize,
		mut on_evict: impl FnMut(usize),
	) -> InsertOutcome {
		if bytes == 0 || bytes > self.budget_bytes {
			return InsertOutcome::TooLarge;
		}

		let mut evicted = 0usize;

		if let Some(&idx) = self.map.get(&rsrc_id) {
			if let Some(node) = self.nodes[idx as usize].as_mut() {
				let old_dmicon = node.dmicon;
				let old_bytes = node.bytes;
				node.dmicon = dmicon;
				node.bytes = bytes;
				self.used_bytes = self
					.used_bytes
					.saturating_sub(old_bytes)
					.saturating_add(bytes);
				if old_dmicon != dmicon {
					on_evict(old_dmicon);
				}
			}
			self.move_to_head(idx);
			while self.used_bytes > self.budget_bytes && self.tail != NONE && self.tail != idx {
				if let Some(old) = self.remove_node(self.tail) {
					on_evict(old);
					evicted += 1;
				} else {
					break;
				}
			}
			self.peak_bytes = self.peak_bytes.max(self.used_bytes);
			return InsertOutcome::Inserted { evicted };
		}

		while self.used_bytes.saturating_add(bytes) > self.budget_bytes && self.tail != NONE {
			if let Some(old) = self.remove_node(self.tail) {
				on_evict(old);
				evicted += 1;
			} else {
				break;
			}
		}

		let node = Node {
			rsrc_id,
			dmicon,
			bytes,
			prev: NONE,
			next: self.head,
		};
		let idx = if let Some(slot) = self.free.pop() {
			self.nodes[slot as usize] = Some(node);
			slot
		} else {
			let slot = self.nodes.len() as u32;
			self.nodes.push(Some(node));
			slot
		};

		if self.head != NONE {
			if let Some(old_head) = self.nodes[self.head as usize].as_mut() {
				old_head.prev = idx;
			}
		} else {
			self.tail = idx;
		}
		self.head = idx;
		self.map.insert(rsrc_id, idx);
		self.used_bytes = self.used_bytes.saturating_add(bytes);
		self.peak_bytes = self.peak_bytes.max(self.used_bytes);
		InsertOutcome::Inserted { evicted }
	}

	/// Drops every cached entry, calling `on_evict` on each handle.
	/// Preserves `peak_bytes` for stats reporting.
	pub fn clear(&mut self, mut on_evict: impl FnMut(usize)) -> usize {
		let mut freed = 0usize;
		for node in self.nodes.drain(..).flatten() {
			on_evict(node.dmicon);
			freed += 1;
		}
		self.map.clear();
		self.free.clear();
		self.head = NONE;
		self.tail = NONE;
		self.used_bytes = 0;
		freed
	}

	fn move_to_head(&mut self, idx: u32) {
		if self.head == idx {
			return;
		}
		let (prev, next) = match self.nodes[idx as usize].as_ref() {
			Some(n) => (n.prev, n.next),
			None => return,
		};
		if prev != NONE
			&& let Some(p) = self.nodes[prev as usize].as_mut()
		{
			p.next = next;
		}
		if next != NONE {
			if let Some(n) = self.nodes[next as usize].as_mut() {
				n.prev = prev;
			}
		} else {
			self.tail = prev;
		}
		let old_head = self.head;
		if let Some(h) = self.nodes[old_head as usize].as_mut() {
			h.prev = idx;
		}
		if let Some(cur) = self.nodes[idx as usize].as_mut() {
			cur.prev = NONE;
			cur.next = old_head;
		}
		self.head = idx;
	}

	fn remove_node(&mut self, idx: u32) -> Option<usize> {
		let node = self.nodes[idx as usize].take()?;
		self.map.remove(&node.rsrc_id);
		self.used_bytes = self.used_bytes.saturating_sub(node.bytes);
		if node.prev != NONE {
			if let Some(p) = self.nodes[node.prev as usize].as_mut() {
				p.next = node.next;
			}
		} else {
			self.head = node.next;
		}
		if node.next != NONE {
			if let Some(n) = self.nodes[node.next as usize].as_mut() {
				n.prev = node.prev;
			}
		} else {
			self.tail = node.prev;
		}
		self.free.push(idx);
		Some(node.dmicon)
	}
}

#[cfg(test)]
mod tests {
	use super::{DecodedIconCache, InsertOutcome};

	#[test]
	fn lru_evicts_by_byte_budget_in_order() {
		let mut cache = DecodedIconCache::new(100);
		let mut evicted = Vec::new();

		assert_eq!(
			cache.insert(1, 0x1001, 40, |p| evicted.push(p)),
			InsertOutcome::Inserted { evicted: 0 }
		);
		assert_eq!(
			cache.insert(2, 0x1002, 40, |p| evicted.push(p)),
			InsertOutcome::Inserted { evicted: 0 }
		);
		assert_eq!(cache.used_bytes(), 80);

		// Touch 1 so 2 becomes the LRU tail.
		assert_eq!(cache.get(1), Some(0x1001));

		// Inserting 50 bytes needs 30 bytes freed -> evicts 2 (40 B), keeps 1.
		assert_eq!(
			cache.insert(3, 0x1003, 50, |p| evicted.push(p)),
			InsertOutcome::Inserted { evicted: 1 }
		);
		assert_eq!(evicted, vec![0x1002]);
		assert_eq!(cache.get(2), None);
		assert_eq!(cache.get(1), Some(0x1001));
		assert_eq!(cache.used_bytes(), 90);
		assert_eq!(cache.peak_bytes(), 90);

		// Inserting a 95-byte entry evicts both 3 (now tail) and 1.
		evicted.clear();
		assert_eq!(
			cache.insert(4, 0x1004, 95, |p| evicted.push(p)),
			InsertOutcome::Inserted { evicted: 2 }
		);
		assert_eq!(evicted, vec![0x1003, 0x1001]);
		assert_eq!(cache.len(), 1);
		assert_eq!(cache.used_bytes(), 95);
		assert_eq!(cache.peak_bytes(), 95);
	}

	#[test]
	fn oversized_and_zero_entries_leave_cache_untouched() {
		let mut cache = DecodedIconCache::new(64);
		let mut evicted = Vec::new();
		assert_eq!(
			cache.insert(1, 0x2001, 32, |p| evicted.push(p)),
			InsertOutcome::Inserted { evicted: 0 }
		);
		assert_eq!(
			cache.insert(2, 0x2002, 0, |p| evicted.push(p)),
			InsertOutcome::TooLarge
		);
		assert_eq!(
			cache.insert(3, 0x2003, 65, |p| evicted.push(p)),
			InsertOutcome::TooLarge
		);
		assert!(evicted.is_empty());
		assert_eq!(cache.len(), 1);
		assert_eq!(cache.get(1), Some(0x2001));
	}

	#[test]
	fn replace_and_clear_release_old_handles() {
		let mut cache = DecodedIconCache::new(100);
		let mut evicted = Vec::new();

		cache.insert(1, 0x3001, 40, |p| evicted.push(p));
		cache.insert(2, 0x3002, 40, |p| evicted.push(p));
		// Replace 1 with a larger 70-byte entry: frees old 0x3001 and evicts 2.
		assert_eq!(
			cache.insert(1, 0x3011, 70, |p| evicted.push(p)),
			InsertOutcome::Inserted { evicted: 1 }
		);
		assert_eq!(evicted, vec![0x3001, 0x3002]);
		assert_eq!(cache.len(), 1);
		assert_eq!(cache.used_bytes(), 70);

		evicted.clear();
		assert_eq!(cache.clear(|p| evicted.push(p)), 1);
		assert_eq!(evicted, vec![0x3011]);
		assert_eq!(cache.len(), 0);
		assert_eq!(cache.used_bytes(), 0);
		assert_eq!(cache.peak_bytes(), 80);
	}
}
