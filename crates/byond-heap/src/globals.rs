use crate::{
	raw_types::{Datum, Value},
	symbols::{self, ScanUnit},
};

// Module addresses are resolved at init by `symbols` (byond_scan): scanned from
// the loaded module where a recipe exists, else the pinned-build fallback. The
// accessors below just hand back what `symbols` resolved. Struct-field offsets
// (further down) are layout facts, not module addresses, so they stay as
// version-bound constants.

/// Whether symbol resolution has run. A `false` here means nothing below is
/// safe to dereference - callers must bail before touching any of it. It
/// guarantees nothing about any individual table: those resolve independently
/// and may be unavailable on this build, so guard each one with the
/// `*_available` helpers below before dereferencing its pointer.
pub fn byond_base_found() -> bool {
	symbols::is_resolved()
}

// Per-table availability. A table is unavailable when it had no scanned recipe
// and the running build isn't the pinned one, so its base address is 0. Every
// scan/resolve site guards on these before dereferencing - a 0 base would read
// address `0 + COUNT_DELTA` and crash. Partial support means the scanner walks
// only the available tables and reports the rest as skipped.
pub fn datum_available() -> bool {
	symbols::available(ScanUnit::Datum)
}
pub fn atom_a_available() -> bool {
	symbols::available(ScanUnit::AtomA)
}
pub fn atom_b_available() -> bool {
	symbols::available(ScanUnit::AtomB)
}
pub fn area_available() -> bool {
	symbols::available(ScanUnit::Area)
}
pub fn image_available() -> bool {
	symbols::available(ScanUnit::Image)
}
pub fn client_available() -> bool {
	symbols::available(ScanUnit::Client)
}
pub fn global_vars_available() -> bool {
	symbols::available(ScanUnit::GlobalVars)
}
pub fn list_available() -> bool {
	symbols::available(ScanUnit::List)
}
pub fn suspended_available() -> bool {
	symbols::available(ScanUnit::Suspended)
}
pub fn strings_available() -> bool {
	symbols::available(ScanUnit::Strings)
}
pub fn obj_type_available() -> bool {
	symbols::available(ScanUnit::ObjType)
}
pub fn procdefs_available() -> bool {
	symbols::available(ScanUnit::ProcDefs)
}
// The census pair. False unless the process called
// `symbols::init_with(ExtraCatalog::Census)` - so a caller that skipped it gets
// walks reporting themselves skipped rather than reading a 0 base. Keyed on
// coverage rather than on a non-null pointer, which is what makes it safe to
// call the walks unconditionally from a scan.
//
// Both platforms carry the recipes now (Linux was re-derived, not ported - see
// `byond_catalog::linux::CENSUS_CATALOG`).
pub fn turf_available() -> bool {
	symbols::available(ScanUnit::Turf)
}
/// The cell-tracking buckets, sized by the turf unit's mask, so both units have
/// to have resolved.
pub fn turf_vis_available() -> bool {
	symbols::available(ScanUnit::Turf) && symbols::available(ScanUnit::TurfVis)
}
pub fn alist_available() -> bool {
	symbols::available(ScanUnit::Alist)
}
pub fn client_wait_available() -> bool {
	symbols::available(ScanUnit::ClientWait)
}
pub fn client_screen_available() -> bool {
	symbols::available(ScanUnit::ClientScreen)
}
pub fn client_images_available() -> bool {
	symbols::available(ScanUnit::ClientImages)
}

// ── erase_ref(tag, data, refcount) ────────────────────────────────────────
// Returns 0 when references remain after BYOND's scan.
// Linux ABI note: erase_ref receives a __m128i by value on the stack where
// [0]=tag [1]=data [2]=refcount, so extern "C" fn(u32,u32,u32) matches.
pub fn erase_ref() -> usize {
	symbols::get().erase_ref
}

// ── Datum object table ────────────────────────────────────────────────────
pub fn datum_table_ptr() -> *const *const *const Datum {
	symbols::get().datum_table_ptr as _
}
pub fn datum_table_count() -> *const u32 {
	symbols::get().datum_table_count as _
}

// ── Atom table A (obj; tag = 0x02) ───────────────────────────────────────
pub fn atom_a_table_ptr() -> *const *const *const u8 {
	symbols::get().atom_a_table_ptr as _
}
pub fn atom_a_table_count() -> *const u32 {
	symbols::get().atom_a_table_count as _
}

// ── Atom table B (mob; tag = 0x03) ───────────────────────────────────────
pub fn atom_b_table_ptr() -> *const *const *const u8 {
	symbols::get().atom_b_table_ptr as _
}
pub fn atom_b_table_count() -> *const u32 {
	symbols::get().atom_b_table_count as _
}

// ── String table ──────────────────────────────────────────────────────────
// Pointer to array of StringEntry* entries, indexed by string ID.
// Each StringEntry starts with a char* at +0.
pub fn strings_table() -> *const *const *const u8 {
	symbols::get().strings_table as _
}
pub fn strings_len() -> *const u32 {
	symbols::get().strings_len as _
}

// ── Global variable arrays ────────────────────────────────────────────────
// Flat parallel arrays: values[i] = Value, variable_names[i] = string ID.
pub fn global_values_ptr() -> *const *const Value {
	symbols::get().global_values_ptr as _
}
pub fn global_value_count() -> *const u32 {
	symbols::get().global_value_count as _
}
pub fn variable_names_ptr() -> *const *const u32 {
	symbols::get().variable_names_ptr as _
}

// ── ObjTypepath table ─────────────────────────────────────────────────────
// Flat array of type prototypes, indexed by ObjTypepath ID.
// Offset +0 of each entry is the StringId (u32) of the type path string.
pub fn obj_type_table() -> *const *const u8 {
	symbols::get().obj_type_table as _
}
pub fn obj_type_count() -> *const u32 {
	symbols::get().obj_type_count as _
}

// Entry stride in the obj_type_table flat array.
#[cfg(target_os = "windows")]
pub const OBJ_TYPE_ENTRY_SIZE: usize = 152;
#[cfg(target_os = "linux")]
pub const OBJ_TYPE_ENTRY_SIZE: usize = 148;

// ── List contents table ───────────────────────────────────────────────────
// Pointer array of *RawList, indexed by list_id (tag = 15 / 0x0F).
pub fn list_table_ptr() -> *const *const *const u8 {
	symbols::get().list_table_ptr as _
}
pub fn list_table_count() -> *const u32 {
	symbols::get().list_table_count as _
}

// ── Image table (tag = 0x0D / 13) ────────────────────────────────────────
// image_delete (Win 0x1F7710, Lin 0x326B50): sub_1FC8E0(instance + 8) →
// VarBlock at +8. Images have no ObjTypepath index - type_id is always u32::MAX
// in findings.
pub fn image_table_ptr() -> *const *const *const u8 {
	symbols::get().image_table_ptr as _
}
pub fn image_table_count() -> *const u32 {
	symbols::get().image_table_count as _
}
pub const IMAGE_VARBLOCK_OFFSET: usize = 8;

// ── Area table (tag = 0x04) ───────────────────────────────────────────────
// Verified: Windows 516.1669 area_delete (0x1F7140), Linux world_teardown
// (0x3359D0).
pub fn area_table_ptr() -> *const *const *const u8 {
	symbols::get().area_table_ptr as _
}
pub fn area_table_count() -> *const u32 {
	symbols::get().area_table_count as _
}

// ── Client table (client_table_ptr) ──────────────────────────────────────
// Win: get_client (0x1C96D0): client_table_ptr[a1] when a1 <
// client_table_count. Win: count dword at 0x42C410, ptr at 0x42C40C.
// Lin: sub_406140: dword_7FA0BC[a1] when a1 < word_7FA0B8 (u16!).
// Lin: count word at 0x7FA0B8, ptr at 0x7FA0BC.
pub fn client_table_ptr() -> *const *const *const u8 {
	symbols::get().client_table_ptr as _
}
pub fn client_table_count_value() -> u32 {
	let addr = symbols::get().client_table_count;
	// Both checked builds (516.1669, 516.1684) compare the client id against
	// this count with `66 3B 05 ...` (`cmp ax, word_...`), so the count is
	// stored as a u16 on Windows too - not a u32. Reading four bytes fused the
	// real count with neighboring data and made the client scan walk past
	// client_table_ptr into junk, crashing scan_varblock on 516.1684.
	unsafe { *(addr as *const u16) as u32 }
}

// Client field offsets come from the platform's scanned recipes at init.
pub fn client_mob_offset() -> usize {
	symbols::get().client_mob_offset
}
pub fn client_slot_a_offset() -> usize {
	symbols::get().client_slot_a_offset
}
pub fn client_slot_b_offset() -> usize {
	symbols::get().client_slot_b_offset
}
pub fn client_screen_offset() -> usize {
	symbols::get().client_screen_offset
}
pub fn client_images_offset() -> usize {
	symbols::get().client_images_offset
}
pub fn client_varblock_offset() -> usize {
	symbols::get().client_varblock_offset
}
pub fn client_world_slot_offset() -> usize {
	symbols::get().client_world_slot_offset
}

// ── Atom instance struct field offsets ────────────────────────────────────
// obj/mob (atom_a/atom_b): VarBlock at +48, type_id at +64.
// area: VarBlock at +40, type_id at +0. Verified from area_delete (0x1F7140
// Win).
pub const ATOM_VARBLOCK_OFFSET: usize = 48;
pub const ATOM_TYPE_FIELD_OFFSET: usize = 64;
pub const AREA_VARBLOCK_OFFSET: usize = 40;
pub const AREA_TYPE_FIELD_OFFSET: usize = 0;

// ── vis_contents / vis_locs (ValueVector*) ────────────────────────────────
// A pair of `ValueVector*` fields, not lists - see raw_types::ValueVector.
// obj/mob carry them at +80/+84 and image at +36/+40
// (byond-re's atom instance layouts, Win 516.1669). An **area has
// neither**, which is why the scan spec makes them optional rather than
// giving every atom family the same pair.
pub const ATOM_VIS_CONTENTS_OFFSET: usize = 80;
pub const ATOM_VIS_LOCS_OFFSET: usize = 84;
pub const IMAGE_VIS_CONTENTS_OFFSET: usize = 36;
pub const IMAGE_VIS_LOCS_OFFSET: usize = 40;

// ── Per-turf VarBlock nodes ───────────────────────────────────────────────
// A bucket array of singly-linked 24-byte nodes, one per turf that has a var
// set away from its type default - allocated lazily, so the cost is "modified
// turfs", not every map cell. Win 1669: verified from the node allocator
// (0x1EE520) and the universal VarBlock accessor's turf branch (0x201A60).
//
// The array length is `mask + 1`, and that is not an inference: the allocator
// stores the mask, increments the same register, stores it as the count, then
// `shl eax,2` into the malloc size. Both are separate globals; only the mask is
// shipped, because its read site is a plain lookup while the count's only site
// depends on a register-allocated `call esi`.
pub fn turf_var_table() -> *const *const *const crate::raw_types::TurfVarNode {
	symbols::get().turf_var_table as _
}
pub fn cell_hash_bucket_mask() -> *const u32 {
	symbols::get().cell_hash_bucket_mask as _
}
pub fn cell_image_tracking_buckets() -> *const *const *const crate::raw_types::CellTrackingNode {
	symbols::get().cell_image_tracking_buckets as _
}

// ── Alist table ───────────────────────────────────────────────────────────
// `/alist` is a second container type with its own id space. The table is a
// 4-byte pointer array; each live slot points at a separately malloc(8)'d
// record whose +0 is an assoc BST root of the same shape a list's is. A free
// slot is a NULL pointer - the free-id stack is a separate structure entirely.
// Win 1669: verified from get_alist_by_id (0x203A10) and the id allocator
// (0x210B10).
pub fn alist_table_ptr() -> *const *const *const u8 {
	symbols::get().alist_table_ptr as _
}
pub fn alist_table_count() -> *const u32 {
	symbols::get().alist_table_count as _
}

// ── client-wait table ─────────────────────────────────────────────────────
// Procs parked until an outside reply arrives (byond-re's sleep notes, "The
// client-wait table"). Read on 516.1687; the counting function the recipe
// matches pins the entry size and free flag on every build in range.
pub fn client_wait_table() -> *const *const u8 {
	symbols::get().client_wait_table as _
}
pub fn client_wait_table_count() -> *const u32 {
	symbols::get().client_wait_table_count as _
}

#[cfg(target_os = "windows")]
pub const CLIENT_WAIT_ENTRY_SIZE: usize = 36;
#[cfg(target_os = "linux")]
pub const CLIENT_WAIT_ENTRY_SIZE: usize = 28;

/// Null, except an `input()`'s `in` source (normally a list) or a number.
#[cfg(target_os = "windows")]
pub const CLIENT_WAIT_VALUE_OFFSET: usize = 0x10; // Value
#[cfg(target_os = "linux")]
pub const CLIENT_WAIT_VALUE_OFFSET: usize = 0x08;

/// Normally the client being waited on, but some callers pass a hardcoded
/// proc's `src`, so it is read as any Value.
#[cfg(target_os = "windows")]
pub const CLIENT_WAIT_OWNER_OFFSET: usize = 0x18; // Value
#[cfg(target_os = "linux")]
pub const CLIENT_WAIT_OWNER_OFFSET: usize = 0x10;

/// The outermost parked `ProcInstance`, chained inward like a queue entry.
/// Null in a free slot, and in a placeholder filed before a request is sent.
#[cfg(target_os = "windows")]
pub const CLIENT_WAIT_FRAME_OFFSET: usize = 0x20; // *mut ProcInstance
#[cfg(target_os = "linux")]
pub const CLIENT_WAIT_FRAME_OFFSET: usize = 0x18;

/// Byte offset of the VarBlock inside a turf tracking node. The node is 24
/// bytes total: cell key at +0, chain `next` at +4, VarBlock filling +8..+24.
pub const TURF_NODE_VARBLOCK_OFFSET: usize = 8;

/// Byte offset of the assoc BST root inside an alist record.
pub const ALIST_ENTRY_ROOT_OFFSET: usize = 0;

/// Byte offset of the reference count inside an alist record. `create_alist`
/// writes 1 here and the tag-0x55 arms of `inc_ref_count` / `dec_ref_count`
/// move it; read on 516.1659, 1669, 1679, 1687 and 1689, both platforms.
pub const ALIST_ENTRY_REF_COUNT_OFFSET: usize = 4;

// ── Suspended proc buffer ─────────────────────────────────────────────────
// Win 1669: verified from erasure_scan_proc_contexts (0x1565C0) decompile.
// Lin 1675: inlined in erase_ref (0x3E6C30) at 0x3E6D00: front=7F8ECC,
//   back=7F8EC8, buffer=7F9924.
// Iteration: buffer[front..back]; NOT a circular ring buffer.

pub fn suspended_procs_front() -> *const u32 {
	symbols::get().suspended_procs_front as _
}
pub fn suspended_procs_back() -> *const u32 {
	symbols::get().suspended_procs_back as _
}
// Points to the buffer-pointer field; dereference once to get the array.
pub fn suspended_procs_buffer() -> *const *const *const u8 {
	symbols::get().suspended_procs_buffer as _
}

// ── ProcDefs table ────────────────────────────────────────────────────────
// 44-byte entries; offset +0 is the path string ID (u32).
pub fn procdefs_table() -> *const *const u8 {
	symbols::get().procdefs_table as _
}
pub fn procdefs_len() -> *const u32 {
	symbols::get().procdefs_len as _
}
pub const PROCDEF_ENTRY_SIZE: usize = 44;

// ── ProcInstance field offsets ────────────────────────────────────────────
// Post-516 layout, from byond-re's ProcInstance notes. Same on both platforms.
pub const PROC_INSTANCE_PROC_ID_OFFSET: usize = 0; // u32
pub const PROC_INSTANCE_USR_OFFSET: usize = 8; // Value (8 B)
pub const PROC_INSTANCE_SRC_OFFSET: usize = 16; // Value (8 B)
pub const PROC_INSTANCE_CONTEXT_OFFSET: usize = 24; // *mut ExecutionContext
pub const PROC_INSTANCE_ARGS_COUNT_OFFSET: usize = 0x2C; // u32
pub const PROC_INSTANCE_ARGS_OFFSET: usize = 0x30; // *mut Value

// ── ExecutionContext field offsets ────────────────────────────────────────
// Fields below +0x18 are identical on Win/Lin (post-1668 layout).
// Fields at/above +0x18: Linux is 4 bytes earlier than Windows.
pub const EC_FILENAME_OFFSET: usize = 0x08; // u32 string ID
pub const EC_LINE_OFFSET: usize = 0x0C; // u32
/// What `filename` holds before any file marker has run, and for good in a
/// world built without debug info. Not a string id: BYOND itself treats it as
/// "no file".
pub const EC_FILENAME_NONE: u32 = 0xFFFF;

/// In a parked copy this points at the callee's copy one level down, not at
/// the caller.
pub const EC_PARENT_CONTEXT_OFFSET: usize = 0x04; // *mut ExecutionContext
pub const EC_PROC_INSTANCE_OFFSET: usize = 0x00; // *mut ProcInstance

#[cfg(target_os = "windows")]
pub const EC_CACHE_OFFSET: usize = 0x1C; // Value (8 B)
#[cfg(target_os = "linux")]
pub const EC_CACHE_OFFSET: usize = 0x18;

#[cfg(target_os = "windows")]
pub const EC_CACHE_KEY_OFFSET: usize = 0x24; // Value (8 B)
#[cfg(target_os = "linux")]
pub const EC_CACHE_KEY_OFFSET: usize = 0x20;

#[cfg(target_os = "windows")]
pub const EC_DOT_OFFSET: usize = 0x34; // Value (8 B) - dot accumulator
#[cfg(target_os = "linux")]
pub const EC_DOT_OFFSET: usize = 0x30;

#[cfg(target_os = "windows")]
pub const EC_LOCALS_PTR_OFFSET: usize = 0x3C; // *mut Value
#[cfg(target_os = "linux")]
pub const EC_LOCALS_PTR_OFFSET: usize = 0x38;

#[cfg(target_os = "windows")]
pub const EC_LOCALS_COUNT_OFFSET: usize = 0x44; // u16
#[cfg(target_os = "linux")]
pub const EC_LOCALS_COUNT_OFFSET: usize = 0x40;

#[cfg(target_os = "windows")]
pub const EC_STACK_OFFSET: usize = 0x40; // *mut Value
#[cfg(target_os = "linux")]
pub const EC_STACK_OFFSET: usize = 0x3C;

#[cfg(target_os = "windows")]
pub const EC_STACK_SIZE_OFFSET: usize = 0x46; // u16
#[cfg(target_os = "linux")]
pub const EC_STACK_SIZE_OFFSET: usize = 0x42;

// The `for` loop state, from byond-re's iterator notes. The active
// loop's block is inline in the EC; outer loops are saved as a linked stack of
// `IteratorStackValue` nodes, whose layout is the same on both platforms.
#[cfg(target_os = "windows")]
pub const EC_ITERATOR_STACK_OFFSET: usize = 0x48; // *mut IteratorStackValue
#[cfg(target_os = "linux")]
pub const EC_ITERATOR_STACK_OFFSET: usize = 0x44;

#[cfg(target_os = "windows")]
pub const EC_ITERATOR_OFFSET: usize = 0x4C; // *mut Value
#[cfg(target_os = "linux")]
pub const EC_ITERATOR_OFFSET: usize = 0x48;

#[cfg(target_os = "windows")]
pub const EC_ITERATOR_ALLOCATED_OFFSET: usize = 0x50; // u32
#[cfg(target_os = "linux")]
pub const EC_ITERATOR_ALLOCATED_OFFSET: usize = 0x4C;

#[cfg(target_os = "windows")]
pub const EC_ITERATOR_LENGTH_OFFSET: usize = 0x54; // u32
#[cfg(target_os = "linux")]
pub const EC_ITERATOR_LENGTH_OFFSET: usize = 0x50;

#[cfg(target_os = "windows")]
pub const EC_ITERATOR_KIND_OFFSET: usize = 0x68; // u8
#[cfg(target_os = "linux")]
pub const EC_ITERATOR_KIND_OFFSET: usize = 0x64;

pub const ITER_NODE_ARRAY_OFFSET: usize = 0;
pub const ITER_NODE_ALLOCATED_OFFSET: usize = 4;
pub const ITER_NODE_LENGTH_OFFSET: usize = 8;
pub const ITER_NODE_KIND_OFFSET: usize = 24;
pub const ITER_NODE_NEXT_OFFSET: usize = 32;

/// Two-turf `block(A, B)`. Its "array" is a six-entry counter block, not
/// owned Values, so it is the one iterator kind whose array is not walked.
pub const ITER_KIND_TURF_BLOCK: u8 = 6;
