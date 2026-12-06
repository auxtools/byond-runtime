// Stand-ins for the BYOND functions that run `call_ext`, each opening a zone
// named after the library function. Same shape as wrappers.cpp: the zone closes
// from a destructor, so a DM runtime error passing through still ends it.
//
// The platforms split the work differently. MSVC kept resolve and invoke in
// one function, so Windows names the zone from the two operands. GCC split
// them, so Linux remembers the names at resolve time, keyed by the function
// pointer, and the invoke half looks them up. See external.rs.

#include <cstdint>
#include <exception>

#ifdef _WIN32
#define LINUX_REGPARM2
#else
#define LINUX_REGPARM2 __attribute__((regparm(2)))
#endif

struct Value {
	uint32_t type;
	uint32_t value;
};

// Must match `ZoneKind` in zones.rs.
static const uint8_t KIND_EXTERNAL = 5;
// The tag of a `load_ext` handle. Reference/symbols/functions.md has the layout.
static const uint32_t VALUE_TAG_EXT_FUNC = 0x45;

extern "C" {
	uint64_t byond_tracy_zone_begin(uint32_t loc, uint8_t kind);
	void byond_tracy_zone_end(uint64_t token, uint8_t unwinding);
}

struct ExternalZone {
	uint64_t token;
	int exceptions_at_open;

	explicit ExternalZone(uint32_t id)
		: token(byond_tracy_zone_begin(id, KIND_EXTERNAL)),
		  exceptions_at_open(std::uncaught_exceptions()) {}

	~ExternalZone() {
		byond_tracy_zone_end(token, std::uncaught_exceptions() > exceptions_at_open);
	}

	ExternalZone(const ExternalZone &) = delete;
	ExternalZone(ExternalZone &&) = delete;
	ExternalZone &operator=(const ExternalZone &) = delete;
	ExternalZone &operator=(ExternalZone &&) = delete;
};

#ifdef _WIN32

extern "C" {
	void *byond_tracy_call_ext_invoke_original = nullptr;
	void *byond_tracy_load_ext_make_ref_original = nullptr;
	void *byond_tracy_call_ext_loaded_invoke_original = nullptr;

	uint32_t byond_tracy_external_named(
		uint32_t library_tag, uint32_t library_data, uint32_t function_tag, uint32_t function_data);
	void byond_tracy_external_handle_made(
		uint32_t handle_id,
		uint32_t library_tag,
		uint32_t library_data,
		uint32_t function_tag,
		uint32_t function_data);
	uint32_t byond_tracy_external_handle(uint32_t handle_id);
}

// Plain cdecl, `Value` back in edx:eax.
//
// `awaited` only exists from 516.1689: a byte BYOND sets when the call parked
// the proc. It is the last argument and the caller cleans the stack, so on an
// older build these wrappers read one stack word past the real arguments and
// hand it to a function that never looks at it. Leaving it out instead would
// make 1689 write that byte through whatever sat in the slot.
using CallExtInvokeFn =
	Value (*)(Value library, Value function, Value *argv, int argc, void *awaited);
using LoadExtMakeRefFn = Value (*)(Value library, Value function);
using CallExtLoadedInvokeFn = Value (*)(Value handle, Value *argv, int argc, void *awaited);

extern "C" Value byond_tracy_call_ext_invoke_hook(
	Value library, Value function, Value *argv, int argc, void *awaited) {
	ExternalZone zone(
		byond_tracy_external_named(library.type, library.value, function.type, function.value));
	return reinterpret_cast<CallExtInvokeFn>(byond_tracy_call_ext_invoke_original)(
		library, function, argv, argc, awaited);
}

extern "C" Value byond_tracy_load_ext_make_ref_hook(Value library, Value function) {
	Value handle = reinterpret_cast<LoadExtMakeRefFn>(byond_tracy_load_ext_make_ref_original)(
		library, function);
	// A failed registration comes back as something other than a handle.
	if ((handle.type & 0xFF) == VALUE_TAG_EXT_FUNC) {
		byond_tracy_external_handle_made(
			handle.value, library.type, library.value, function.type, function.value);
	}
	return handle;
}

extern "C" Value byond_tracy_call_ext_loaded_invoke_hook(
	Value handle, Value *argv, int argc, void *awaited) {
	ExternalZone zone(byond_tracy_external_handle(handle.value));
	return reinterpret_cast<CallExtLoadedInvokeFn>(byond_tracy_call_ext_loaded_invoke_original)(
		handle, argv, argc, awaited);
}

#else

// Only the function pointer is read.
struct ExtFuncRefHead {
	void *fn;
};

extern "C" {
	void *byond_tracy_ext_lib_resolve_function_original = nullptr;
	void *byond_tracy_ext_func_invoke_original = nullptr;

	void byond_tracy_external_resolved(
		uintptr_t target,
		uint32_t library_tag,
		uint32_t library_data,
		uint32_t function_tag,
		uint32_t function_data);
	uint32_t byond_tracy_external_pointer(uintptr_t target);
}

// The library Value arrives in eax/edx, the function Value and the out pointer
// on the stack. Same typedef as dmeow's runtime/byond_calls.cpp.
using ExtLibResolveFn = bool(LINUX_REGPARM2 *)(Value library, Value function, ExtFuncRefHead *out);
// Plain cdecl, with the Value coming back through a hidden callee-popped
// pointer. `awaited` only exists from 516.1689: a byte BYOND sets when the call
// parked the proc. It is the last argument and only the hidden pointer is
// callee-popped, so passing it through is harmless on an older build, which
// never reads it.
using ExtFuncInvokeFn = Value (*)(ExtFuncRefHead *ref, int argc, Value *argv, void *awaited);

extern "C" LINUX_REGPARM2 bool byond_tracy_ext_lib_resolve_function_hook(
	Value library, Value function, ExtFuncRefHead *out) {
	bool resolved = reinterpret_cast<ExtLibResolveFn>(
		byond_tracy_ext_lib_resolve_function_original)(library, function, out);
	if (resolved && out->fn != nullptr) {
		byond_tracy_external_resolved(
			reinterpret_cast<uintptr_t>(out->fn),
			library.type,
			library.value,
			function.type,
			function.value);
	}
	return resolved;
}

extern "C" Value byond_tracy_ext_func_invoke_hook(
	ExtFuncRefHead *ref, int argc, Value *argv, void *awaited) {
	ExternalZone zone(byond_tracy_external_pointer(reinterpret_cast<uintptr_t>(ref->fn)));
	return reinterpret_cast<ExtFuncInvokeFn>(byond_tracy_ext_func_invoke_original)(
		ref, argc, argv, awaited);
}

#endif
