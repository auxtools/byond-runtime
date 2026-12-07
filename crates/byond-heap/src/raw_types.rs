/// VarBlock - 16 bytes. Inline in Datum at +4 and in atom structs at +48.
#[repr(C)]
pub struct VarBlock {
	pub var_array_ptr: *mut VarArrayEntry, // +0
	pub var_count: u16,                    // +4
	pub var_capacity: u16,                 // +6
	pub generation_ctr: u16,               // +8
	pub lock: u8,                          // +10
	pub _pad: u8,                          // +11 (pub so tests can build one)
	pub observer_ptr: u32,                 // +12
}

/// Datum object - 28 bytes.
/// datum_table[datum_id] → *mut Datum (null = unallocated slot)
#[repr(C)]
pub struct Datum {
	pub type_id: u32,        // +0
	pub var_block: VarBlock, // +4..+20
	pub flags: u32,          // +20  (bit 0x10 = deletion in progress)
	pub refcount: u32,       // +24  (0x70000000 = re-entry guard)
}

/// BYOND Value - 8 bytes, stored as tag/data dwords.
///
/// `tag` is the raw dword as stored; only its low byte is the tag, so every
/// comparison site masks with `& 0xFF`. The walk hands these out unmasked so a
/// visitor that cares about the high bytes can still see them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Value {
	pub tag: u32,  // +0
	pub data: u32, // +4
}

/// One entry in a datum/atom's variable array - 16 bytes, sorted by
/// var_name_id.
#[repr(C)]
pub struct VarArrayEntry {
	pub var_slot_index: u32, // +0  index into variable_names[]
	pub var_name_id: u32,    // +4  string-table ID (sort key)
	pub value_tag: u32,      // +8
	pub value_data: u32,     // +12
}

/// BYOND list backing store - 24 bytes (malloc(0x18)).
/// list_table[list_id] -> *mut RawList (null = free slot).
/// vector_part is a dense array of `length` Values (plain elements + assoc
/// keys). Confirmed by Value_array_release which iterates `length` Values
/// backward decrementing refcounts.
#[repr(C)]
pub struct RawList {
	pub vector_part: *mut Value,    // +0  dense Value array, `length` entries
	pub assoc_part: *mut AssocNode, // +4  assoc BST root (null if no assoc)
	pub allocated: u32,             // +8  capacity
	pub length: u32,                // +12 element count
	pub ref_count: u32,             // +16
	pub _catch_frame: u32,          // +20 (pub so tests can build one)
}

/// Per-turf var tracking node - 24 bytes (`malloc(0x18)` in `sub_1EE520`,
/// Win 1669).
///
/// Allocated lazily: a turf only gets one once a var is written away from its
/// type default, so the population is "modified turfs", not every map cell.
///
/// The VarBlock genuinely starts at `+8` - four independent witnesses, the
/// clearest being the map-resize rehash, which copies the whole thing with a
/// single 16-byte `movups xmmword ptr [eax+8]`. That also settles the two
/// fields a prior doc listed separately: node `+16` and `+20` are the
/// VarBlock's own `generation_ctr` and `observer_ptr`, not extra node fields.
///
/// **Not to be confused with the image-tracking nodes** hanging off the other
/// bucket array that shares this one's sizing globals. Those are 52 bytes and
/// pooled on a freelist; reading their `+40` off one of these runs past a
/// 24-byte allocation.
#[repr(C)]
pub struct TurfVarNode {
	pub cell: u32,                // +0  turf cell id - the hash key
	pub next: *const TurfVarNode, // +4  bucket chain, NULL-terminated
	pub var_block: VarBlock,      // +8..+24
}

/// The first fields of a cell-tracking node, which hangs off the bucket array
/// `cell_image_tracking_buckets`. **Only the head is mapped**: the real node is
/// 52 bytes on 516.1659..=1669 and 48 from 1679, and everything past
/// `vis_locs` moved between the two, so do not take `size_of` as an allocation
/// size or add a field past `+0x1C` without checking both. Offsets verified on
/// 516.1659, 1669, 1679, 1687 and 1689, both platforms.
///
/// **Not the turf var node** ([`TurfVarNode`]): that one sits in the other
/// bucket array and is 24 bytes.
#[repr(C)]
pub struct CellTrackingNode {
	pub cell: u32,                        // +0x00 map cell id, the hash key
	pub next: *const CellTrackingNode,    // +0x04 bucket chain, NULL-terminated
	pub obj_contents_head: u32,           // +0x08
	pub mob_contents_head: u32,           // +0x0C
	pub attached_images: u32,             // +0x10
	pub vis_contents: *const ValueVector, // +0x14 what this turf shows
	pub vis_locs: *const ValueVector,     // +0x18 atoms and images that show this turf
}

/// Assoc red-black tree node. **The real node is 32 bytes** (`malloc(0x20)` at
/// every insert site); this maps only the first 24, which is every field the
/// walk reads. `parent` at +24 and the color byte at +28 are deliberately
/// omitted, and do not
/// take `size_of::<AssocNode>()` as the allocation size.
///
/// Field provenance is assoc_tree_free (0x10D150 on 1669 W):
/// Value_release(i+2) confirms value at +8; *a1 = i[4] (iterates left at +16);
/// recursive call on i+5 (right at +20). Key at +0 is non-owning (already in
/// vector_part); value at +8 is owning. That function is also why this struct
/// was documented as a whole 24-byte node until 2026-08-04 - teardown never
/// touches the last 8.
#[repr(C)]
pub struct AssocNode {
	pub key: Value,            // +0  non-owning key copy (already in vector_part)
	pub value: Value,          // +8  owning value ref (Value_release'd on destroy)
	pub left: *mut AssocNode,  // +16 left child (iterated)
	pub right: *mut AssocNode, // +20 right child (recursed)
}

/// The `vis_contents` / `vis_locs` container - 16 bytes.
///
/// **Not a `RawList`**, though it is easy to take for one. A
/// `RawList` is 24 bytes with `assoc_part` at `+4` and `length` at `+12`; this
/// is an anonymous struct built by `sub_1F9710` (Win 516.1669) as
/// `operator new(0x10)`, then `malloc(0x20)` for `allocated = 4` - 8-byte
/// elements, so they really are `Value`s.
///
/// Pooled on a private freelist (head at `0x42D9A0`, count at `0x42D9A4`),
/// linked through `+12`. Lives at obj/mob `+80`/`+84` and image `+36`/`+40`.
///
/// It carries **no list-table id**, which is why `get_indexed_element`
/// dispatches these on their own tags (`0x4B`..`0x4D`, `0x54`) rather than as
/// tag 15, and why a census never sees one in its list inventory. Mislabeling
/// it never produced a wrong *number* only because `allocated` happens to sit
/// at `+8` in both layouts - reading `length` or `assoc_part` off one would be
/// garbage.
#[repr(C)]
pub struct ValueVector {
	pub data: *mut Value,       // +0  dense Value array, `count` live entries
	pub count: u32,             // +4  live elements
	pub allocated: u32,         // +8  capacity; what BYOND charges 8 bytes each for
	pub freelist_next: *mut u8, // +12 pool link, meaningless while live
}
