fn main() {
	println!("cargo:rerun-if-changed=src/wrappers.cpp");
	println!("cargo:rerun-if-changed=src/send_maps.cpp");
	println!("cargo:rerun-if-changed=src/external.cpp");
	println!("cargo:rerun-if-changed=src/erase.cpp");
	println!("cargo:rerun-if-changed=src/zone_exit.hpp");
	cc::Build::new()
		.file("src/wrappers.cpp")
		.file("src/send_maps.cpp")
		.file("src/external.cpp")
		.file("src/erase.cpp")
		.cpp(true)
		// std::uncaught_exceptions
		.std("c++17")
		// MSVC emits no cleanup for an exception passing through unless asked,
		// and scan_mem is left by BYOND's GarbageScanFinished, so its zone would
		// never close. /EHs and not /EHsc, which assumes extern "C" never throws.
		.flag_if_supported("/EHs")
		.compile("byond-tracy-wrappers");
}
