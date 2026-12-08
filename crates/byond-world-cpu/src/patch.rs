//! `get_world_var` answers `world.cpu` (case 77) and `world.map_cpu` (case 315)
//! with the same 23 bytes, only the global differs:
//!
//! ```text
//! sub  esp, 8
//! push dword [world_cpu_value]      ; or world_map_cpu_value
//! push ebx                          ; the out Value*
//! call make_number_value
//! add  esp, 0Ch
//! jmp  <shared exit>
//! ```
//!
//! The first 9 bytes of each become a `jmp` to a stub that does the `sub esp,
//! 8`, pushes the newest sample instead, and jumps back to the `push ebx`. The
//! stack at the `call` is what it was. BYOND's stored averages, and its
//! decision to skip map sending (made from the average still on the x87 stack),
//! stay as they were.

use crate::code::{StubPage, byond_module, expect_stock, pin_library, rel32, resolve, write_code};
use byond_catalog::linux::SPEEDUPS_CATALOG;

/// What the stubs read: `u8` next-slot indexes and 16-slot `f32` rings, both
/// written once per tick by `server_tick`.
struct Rings {
	cpu_index: u32,
	cpu_table: u32,
	presend_index: u32,
	presend_table: u32,
}

/// The bytes the jump replaces: `sub esp, 8; push dword [global]`.
const REPLACED: usize = 9;

/// A site as BYOND ships it, through the `call`'s opcode: also proves it is
/// the case that reads `global`.
fn stock(global: usize) -> [u8; 11] {
	let mut bytes = [0x83, 0xEC, 0x08, 0xFF, 0x35, 0, 0, 0, 0, 0x53, 0xE8];
	bytes[5..9].copy_from_slice(&(global as u32).to_le_bytes());
	bytes
}

/// `jmp stub`, padded with `int3` to the `push ebx`. The padding never runs:
/// the stub comes back past it.
fn jump(site: usize, stub: usize) -> [u8; REPLACED] {
	let mut bytes = [0xCC; REPLACED];
	bytes[0] = 0xE9;
	bytes[1..5].copy_from_slice(&rel32(site, stub));
	bytes
}

/// `sub esp, 0Ch` (BYOND's 8, plus the argument slot), `push eax`. eax is the
/// one register the stubs use, saved so no build's register use matters.
const OPEN: [u8; 4] = [0x83, 0xEC, 0x0C, 0x50];

/// `eax = (index - 1) & 0xF`, the slot `server_tick` wrote last. For the
/// pre-send ring that is auxcpu's `(index + 15) % 16`: its index is 0..=15.
fn newest_slot(index: u32) -> [u8; 11] {
	let mut bytes = [0x0F, 0xB6, 0x05, 0, 0, 0, 0, 0x48, 0x83, 0xE0, 0x0F];
	bytes[3..7].copy_from_slice(&index.to_le_bytes());
	bytes
}

/// `[table + eax*4]` after a one-byte opcode and the ModRM's `reg` field.
fn table_operand(op: u8, modrm_reg: u8, table: u32) -> [u8; 7] {
	let mut bytes = [op, (modrm_reg << 3) | 0x04, 0x85, 0, 0, 0, 0];
	bytes[3..7].copy_from_slice(&table.to_le_bytes());
	bytes
}

/// `world.cpu`: the newest `cpu_value_table` sample, copied as it is.
fn cpu_stub(rings: &Rings) -> Vec<u8> {
	[
		&OPEN[..],
		&newest_slot(rings.cpu_index),
		// mov eax, [cpu_value_table + eax*4]
		&table_operand(0x8B, 0, rings.cpu_table),
		// mov [esp+4], eax
		&[0x89, 0x44, 0x24, 0x04],
		// pop eax
		&[0x58],
	]
	.concat()
}

/// `world.map_cpu`: the newest post-send sample minus the newest pre-send one,
/// auxcpu's `read_map_cpu`. On a tick that skipped map sending there is no new
/// pre-send sample and an older one gets subtracted, same as auxcpu.
fn map_cpu_stub(rings: &Rings) -> Vec<u8> {
	[
		&OPEN[..],
		&newest_slot(rings.cpu_index),
		// fld dword [cpu_value_table + eax*4]
		&table_operand(0xD9, 0, rings.cpu_table),
		&newest_slot(rings.presend_index),
		// fsub dword [presend_cpu_value_table + eax*4]
		&table_operand(0xD8, 4, rings.presend_table),
		// fstp dword [esp+4]
		&[0xD9, 0x5C, 0x24, 0x04],
		// pop eax
		&[0x58],
	]
	.concat()
}

pub fn install() -> Result<(), String> {
	let (module, build) = byond_module()?;
	let find = |name| resolve(&module, build, SPEEDUPS_CATALOG, name);
	let cpu_site = find("get_world_var_cpu")?;
	let map_cpu_site = find("get_world_var_map_cpu")?;
	let rings = Rings {
		cpu_index: find("cpu_index")? as u32,
		cpu_table: find("cpu_value_table")? as u32,
		presend_index: find("presend_cpu_index")? as u32,
		presend_table: find("presend_cpu_value_table")? as u32,
	};
	expect_stock(
		cpu_site,
		&stock(find("world_cpu_value")?),
		"get_world_var's world.cpu case",
	)?;
	expect_stock(
		map_cpu_site,
		&stock(find("world_map_cpu_value")?),
		"get_world_var's world.map_cpu case",
	)?;
	pin_library()?;

	// everything that can fail without touching BYOND comes first, so an error
	// leaves both sites stock
	let mut page = StubPage::new()?;
	let cpu_stub = page.push(&[&cpu_stub(&rings)], cpu_site + REPLACED);
	let map_cpu_stub = page.push(&[&map_cpu_stub(&rings)], map_cpu_site + REPLACED);
	page.finish()?;
	write_code(cpu_site, &jump(cpu_site, cpu_stub))?;
	write_code(map_cpu_site, &jump(map_cpu_site, map_cpu_stub))
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::mem;

	#[repr(C)]
	struct FakeRings {
		cpu_index: u8,
		presend_index: u8,
		cpu: [f32; 16],
		presend: [f32; 16],
	}

	/// eax going into a stub, to check it comes out the same.
	const EAX: u32 = 0x5EED_CAFE;

	/// Runs each stub for real, on rings in this process: every pair of
	/// indexes, against auxcpu's own formulas. The stub's `jmp back` lands on
	/// a tail that takes the pushed argument off the stack, as the `call` would
	/// see it, and hands it back with eax: `(argument << 32) | eax`.
	#[test]
	fn stubs_push_what_auxcpu_reads() {
		let mut fake = Box::new(FakeRings {
			cpu_index: 0,
			presend_index: 0,
			// spread out, with a pair far enough apart in size that the
			// subtraction has to round
			cpu: std::array::from_fn(|i| 3.7 * i as f32 + 0.1),
			presend: std::array::from_fn(|i| 1.3e-3 * i as f32 + 2.9e-7),
		});
		fake.cpu[5] = 1.0e30;
		fake.presend[9] = 1.0e-30;
		let base = &raw const *fake as usize;
		let rings = Rings {
			cpu_index: (base + mem::offset_of!(FakeRings, cpu_index)) as u32,
			cpu_table: (base + mem::offset_of!(FakeRings, cpu)) as u32,
			presend_index: (base + mem::offset_of!(FakeRings, presend_index)) as u32,
			presend_table: (base + mem::offset_of!(FakeRings, presend)) as u32,
		};

		let mut page = StubPage::new().unwrap();
		// mov edx, [esp] ; add esp, 0Ch ; ret
		let tail = page.push_code(&[&[0x8B, 0x14, 0x24, 0x83, 0xC4, 0x0C, 0xC3]]);
		let mut entry = |stub: Vec<u8>| {
			let stub = page.push(&[&stub], tail);
			// mov eax, EAX ; jmp stub
			page.push(&[&[0xB8], &EAX.to_le_bytes()], stub)
		};
		let cpu = entry(cpu_stub(&rings));
		let map_cpu = entry(map_cpu_stub(&rings));
		page.finish().unwrap();
		// SAFETY: both entries return through the tail, cdecl with no
		// arguments.
		let (cpu, map_cpu) = unsafe {
			(
				mem::transmute::<usize, extern "C" fn() -> u64>(cpu),
				mem::transmute::<usize, extern "C" fn() -> u64>(map_cpu),
			)
		};

		for cpu_index in 0..16u8 {
			for presend_index in 0..16u8 {
				fake.cpu_index = cpu_index;
				fake.presend_index = presend_index;
				// auxcpu's current_index, read_map_cpu_at_index and pre_map_lag
				let index = usize::from(cpu_index.wrapping_sub(1) & 0xF);
				let lag = usize::from(cpu_index.wrapping_sub(presend_index) & 0xF);
				let want_cpu = fake.cpu[index];
				let want_map_cpu = want_cpu - fake.presend[(index + 16 - lag) & 0xF];

				for (name, stub, want) in
					[("cpu", cpu, want_cpu), ("map_cpu", map_cpu, want_map_cpu)]
				{
					let out = stub();
					assert_eq!(
						(out >> 32) as u32,
						want.to_bits(),
						"{name}, indexes {cpu_index} and {presend_index}: got {}, want {want}",
						f32::from_bits((out >> 32) as u32)
					);
					assert_eq!(out as u32, EAX, "{name} changed eax");
				}
			}
		}
	}
}
