// How a wrapper's zone tells a normal return from a C++ exception passing
// through: only `run` sets the flag, after the call came back, so a destructor
// that finds it unset is running because of an exception. The wrappers run on
// every proc call, where the two `std::uncaught_exceptions()` calls this could
// be written with cost more than the rest of the wrapper together.
#pragma once
#include <type_traits>

struct ZoneExit {
	bool returned = false;

	template <typename Call>
	auto run(Call call) {
		if constexpr (std::is_void_v<decltype(call())>) {
			call();
			returned = true;
		} else {
			auto result = call();
			returned = true;
			return result;
		}
	}
};
