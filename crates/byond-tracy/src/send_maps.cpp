// Linux 516.1687 only. The register/stack splits are checked against both the
// callers and the entry loads, not Hex-Rays' guessed vector arguments.
#ifndef _WIN32
#include <cstdint>
#include <exception>

extern thread_local unsigned byond_tracy_send_maps_depth;
static thread_local unsigned client_depth = 0;

extern "C" {
	uint64_t byond_tracy_map_begin(uint32_t loc);
	void byond_tracy_map_end(uint64_t token, uint8_t unwinding);
	void *byond_tracy_send_maps_client_original = nullptr;
	void *byond_tracy_send_client_atom_deltas_original = nullptr;
	void *byond_tracy_send_client_mob_changes_original = nullptr;
	void *byond_tracy_send_client_turfmap_original = nullptr;
	void *byond_tracy_send_client_animations_original = nullptr;
	void *byond_tracy_send_maps_thread_dispatch_original = nullptr;
}

struct MapZone {
	bool active;
	uint64_t token;
	int exceptions_at_open;

	MapZone(uint32_t loc, bool active)
		: active(active), token(active ? byond_tracy_map_begin(loc) : 0),
		  exceptions_at_open(std::uncaught_exceptions()) {}
	~MapZone() {
		if (active)
			byond_tracy_map_end(token, std::uncaught_exceptions() > exceptions_at_open);
	}
	MapZone(const MapZone &) = delete;
	MapZone &operator=(const MapZone &) = delete;
};

using ClientFn = uint32_t(__attribute__((regparm(1))) *)(uint32_t);
extern "C" __attribute__((regparm(1))) uint32_t byond_tracy_send_maps_client_hook(uint32_t client) {
	struct ClientScope {
		ClientScope() { ++client_depth; }
		~ClientScope() { --client_depth; }
	} scope;
	MapZone zone(6, true);
	return reinterpret_cast<ClientFn>(byond_tracy_send_maps_client_original)(client);
}

using AtomFn = uint32_t(__attribute__((regparm(3))) *)(uint32_t, void *, void *, uint8_t *);
extern "C" __attribute__((regparm(3))) uint32_t byond_tracy_send_client_atom_deltas_hook(
	uint32_t client, void *container, void *message, uint8_t *more_pending) {
	MapZone zone(7, client_depth != 0);
	return reinterpret_cast<AtomFn>(byond_tracy_send_client_atom_deltas_original)(
		client, container, message, more_pending);
}

// Five stack words follow eax/edx/ecx. Keeping them as words avoids GCC
// choosing a different ABI for the decompiler's made-up __m128i parameter.
using MobFn = uint32_t(__attribute__((regparm(3))) *)(
	uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
extern "C" __attribute__((regparm(3))) uint32_t byond_tracy_send_client_mob_changes_hook(
	uint32_t client, uint32_t tag, uint32_t id, uint32_t a, uint32_t b,
	uint32_t c, uint32_t d, uint32_t flags) {
	MapZone zone(8, client_depth != 0);
	return reinterpret_cast<MobFn>(byond_tracy_send_client_mob_changes_original)(
		client, tag, id, a, b, c, d, flags);
}

using TurfmapFn = uint32_t(__attribute__((regparm(2))) *)(void *, uint32_t);
extern "C" __attribute__((regparm(2))) uint32_t byond_tracy_send_client_turfmap_hook(
	void *message, uint32_t client) {
	MapZone zone(9, client_depth != 0);
	return reinterpret_cast<TurfmapFn>(byond_tracy_send_client_turfmap_original)(message, client);
}

using AnimationsFn = uint32_t (*)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
extern "C" uint32_t byond_tracy_send_client_animations_hook(
	uint32_t client, uint32_t tag, uint32_t id, uint32_t pending, uint32_t flags) {
	MapZone zone(10, client_depth != 0);
	return reinterpret_cast<AnimationsFn>(byond_tracy_send_client_animations_original)(
		client, tag, id, pending, flags);
}

using DispatchFn = uint32_t (*)(void *, uint32_t, uint32_t, uint32_t, uint32_t);
extern "C" uint32_t byond_tracy_send_maps_thread_dispatch_hook(
	void *pool, uint32_t a, uint32_t b, uint32_t threads, uint32_t grain) {
	MapZone zone(11, byond_tracy_send_maps_depth != 0);
	return reinterpret_cast<DispatchFn>(byond_tracy_send_maps_thread_dispatch_original)(
		pool, a, b, threads, grain);
}
#endif
