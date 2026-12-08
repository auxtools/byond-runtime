//! Finding BYOND and writing its code: the part of byond-speedups' `code.rs`
//! this patch needs, copied so the crate stands alone.

use byond_scan::{Module, Recipe, resolve_recipe};
use std::{ffi::c_void, mem, slice};

/// BYOND's module, and which 516 build it is.
pub fn byond_module() -> Result<(Module, u32), String> {
	let (version, build) =
		byond_scan::version().map_err(|err| format!("BYOND version unreadable: {err}"))?;
	if version != 516 {
		return Err(format!(
			"only BYOND 516 is supported, not {version}.{build}"
		));
	}
	let module = Module::current().map_err(|err| format!("BYOND module not found: {err}"))?;
	Ok((module, build))
}

pub fn resolve(
	module: &Module,
	build: u32,
	catalog: &'static [Recipe],
	name: &str,
) -> Result<usize, String> {
	let recipe = catalog
		.iter()
		.find(|recipe| recipe.name == name && recipe.versions.contains(build))
		.ok_or_else(|| format!("{name} has no recipe checked on 516.{build}"))?;
	resolve_recipe(module, recipe, |_| None).map_err(|err| format!("{name}: {err}"))
}

/// Refuses unless the live code is exactly `stock`, so a hook somebody else
/// already put there never gets overwritten.
pub fn expect_stock(address: usize, stock: &[u8], what: &str) -> Result<(), String> {
	// SAFETY: only called on addresses inside BYOND's mapped code.
	let live = unsafe { slice::from_raw_parts(address as *const u8, stock.len()) };
	if live == stock {
		return Ok(());
	}
	Err(format!(
		"{what} at {address:#x} is not BYOND's stock code (already patched by something else?)"
	))
}

/// The displacement a 5-byte `call`/`jmp` at `site` needs to reach `target`.
pub fn rel32(site: usize, target: usize) -> [u8; 4] {
	(target as u32)
		.wrapping_sub((site as u32).wrapping_add(5))
		.to_le_bytes()
}

pub fn write_code(address: usize, bytes: &[u8]) -> Result<(), String> {
	// SAFETY: BYOND's own code, made writable for the length of the copy.
	unsafe {
		let _guard = region::protect_with_handle(
			address as *const u8,
			bytes.len(),
			region::Protection::READ_WRITE_EXECUTE,
		)
		.map_err(|err| format!("could not make {address:#x} writable: {err}"))?;
		std::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
	}
	Ok(())
}

/// Code built at run time: the stubs hold BYOND's addresses, which are only
/// known once BYOND is loaded.
pub struct StubPage {
	page: region::Allocation,
	code: Vec<u8>,
}

impl StubPage {
	pub fn new() -> Result<Self, String> {
		let page = region::alloc(1, region::Protection::READ_WRITE)
			.map_err(|err| format!("could not allocate a page for stubs: {err}"))?;
		Ok(Self {
			page,
			code: Vec::new(),
		})
	}

	fn next(&self) -> usize {
		self.page.as_ptr::<u8>() as usize + self.code.len()
	}

	/// Appends `parts` and returns where they start.
	pub fn push_code(&mut self, parts: &[&[u8]]) -> usize {
		let start = self.next();
		for part in parts {
			self.code.extend_from_slice(part);
		}
		start
	}

	/// Appends `parts` followed by `jmp back`, and returns where it starts.
	pub fn push(&mut self, parts: &[&[u8]], back: usize) -> usize {
		let start = self.push_code(parts);
		let jmp = self.next();
		self.code.push(0xE9);
		self.code.extend_from_slice(&rel32(jmp, back));
		start
	}

	/// Copies the stubs in and makes the page executable. It is never freed:
	/// BYOND's code points into it from here on.
	pub fn finish(mut self) -> Result<(), String> {
		let base = self.page.as_mut_ptr::<u8>();
		// SAFETY: a fresh writable page, and the stubs are well under a page.
		unsafe {
			std::ptr::copy_nonoverlapping(self.code.as_ptr(), base, self.code.len());
			region::protect(base, self.page.len(), region::Protection::READ_EXECUTE)
				.map_err(|err| format!("could not make the stub page executable: {err}"))?;
		}
		mem::forget(self.page);
		Ok(())
	}
}

/// BYOND unloads a `call_ext` library on a reboot. The install state lives in
/// this library, so it stays loaded, or the next world's init would find its
/// own jumps and refuse.
pub fn pin_library() -> Result<(), String> {
	// SAFETY: `dladdr` and `dlopen` on this library's own path.
	unsafe {
		let mut info: libc::Dl_info = mem::zeroed();
		if libc::dladdr(pin_library as *const c_void, &mut info) == 0 {
			return Err("could not find this library's own path to keep it loaded".to_owned());
		}
		if libc::dlopen(info.dli_fname, libc::RTLD_NOW | libc::RTLD_NODELETE).is_null() {
			return Err("could not keep this library loaded".to_owned());
		}
	}
	Ok(())
}
