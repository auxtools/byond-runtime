// SPDX-License-Identifier: MPL-2.0

//! Per-client map update divisor setter (`client + 0x90`) for 516.1687 and
//! 516.1694 on 32-bit Linux.
//!
//! `send_maps` services a client slot only on ticks where `(slot +
//! send_maps_tick_counter) % client->update_divisor == 0`. Stock BYOND
//! initializes that byte to `1` in `client_slot_init` and otherwise only
//! updates it from inbound client message `0x17`, so DM cannot throttle
//! individual clients (such as ghosts or AFK observers).
//!
//! Behind `BYOND_SPEEDUPS_CLIENT_UPDATE_DIVISOR` (`on` / `off`, default `on`):
//! - exposes `byond_speedups_set_client_update_divisor` and
//!   `byond_speedups_get_client_update_divisor`;
//! - intercepts case `0x17` of `client_message_dispatch` so an inbound client
//!   divisor never lowers our server floor (`effective = max(server, client)`),
//!   and lowering the server floor back to `1` restores the client's own value;
//! - detours `client_slot_init` so a reconnected or reused slot starts fresh at
//!   `(server = 1, client = 1)`.

use crate::{
	GameThreadCell,
	byond::{TAG_CLIENT, on_game_thread, read, write},
	code::{InstallCtx, JMP, StubPage, detour, expect_mask, switch_on, write_rel32_branch},
};
use byond_catalog::linux::{CATALOG, SPEEDUPS_CATALOG};
use std::{
	arch::naked_asm,
	sync::{
		OnceLock,
		atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

const CLIENT_SLOT_ID_OFF: usize = 0x00;
const CLIENT_UPDATE_DIVISOR_OFF: usize = 0x90;

// Verified on 516.1687 (`0x408A30`) and 516.1694 (`0x409810`) Linux.
const SLOT_INIT_ENTRY_MASK: &str =
	"55 D9 EE BD FF FF 00 00 31 C9 57 BF FF FF 00 00 56 89 D6 53 89 C3 0F B7 F6 83 EC 18 66 89 10";

// Case `0x17` inside `client_message_dispatch`, verified on 516.1687
// (`0x35C53C`) and 516.1694 (`0x35D493`) Linux.
const MSG_WRITE_SITE_MASK: &str = "BA 01 00 00 00 66 85 C0 0F 44 C2 BA FF 00 00 00 66 39 D0 0F 47 \
                                   C2 83 C4 10 88 83 90 00 00 00 E9";
const MSG_WRITE_PATCH_OFF: usize = 0x19;
const MSG_WRITE_PATCH_LEN: usize = 6;
const MSG_WRITE_RESUME_OFF: usize = 0x1F;

struct Globals {
	client_table_ptr: usize,
	client_table_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlotDivisor {
	server: u8,
	client: u8,
}

impl SlotDivisor {
	const DEFAULT: Self = Self {
		server: 1,
		client: 1,
	};

	fn effective(self) -> u8 {
		self.server.max(self.client).max(1)
	}
}

struct DivisorTable {
	slots: Vec<SlotDivisor>,
}

impl DivisorTable {
	fn new() -> Self {
		Self { slots: Vec::new() }
	}

	fn slot_mut(&mut self, slot: u16) -> &mut SlotDivisor {
		let idx = usize::from(slot);
		if idx >= self.slots.len() {
			self.slots.resize(idx + 1, SlotDivisor::DEFAULT);
		}
		&mut self.slots[idx]
	}

	fn seed(&mut self, slot: u16, live_divisor: u8) {
		*self.slot_mut(slot) = SlotDivisor {
			server: 1,
			client: live_divisor.max(1),
		};
	}

	fn set_server(&mut self, slot: u16, divisor: u8) -> u8 {
		let entry = self.slot_mut(slot);
		entry.server = divisor.max(1);
		entry.effective()
	}

	fn on_client_msg(&mut self, slot: u16, requested: u8) -> (u8, bool) {
		let req = requested.max(1);
		let entry = self.slot_mut(slot);
		entry.client = req;
		let eff = entry.effective();
		(eff, eff > req)
	}

	fn on_slot_init(&mut self, slot: u16) {
		if let Some(entry) = self.slots.get_mut(usize::from(slot)) {
			*entry = SlotDivisor::DEFAULT;
		}
	}

	fn clear_server_floors(&mut self) {
		for entry in &mut self.slots {
			entry.server = 1;
		}
	}

	fn effective_for(&self, slot: u16) -> u8 {
		self.slots
			.get(usize::from(slot))
			.copied()
			.unwrap_or(SlotDivisor::DEFAULT)
			.effective()
	}
}

static GLOBALS: OnceLock<Globals> = OnceLock::new();
static STATE: OnceLock<GameThreadCell<DivisorTable>> = OnceLock::new();
static ORIG_CLIENT_SLOT_INIT: AtomicUsize = AtomicUsize::new(0);
static INSTALLED: AtomicU8 = AtomicU8::new(0);
static SET_COUNT: AtomicU64 = AtomicU64::new(0);
static MSG_COUNT: AtomicU64 = AtomicU64::new(0);
static MSG_OVERRIDES: AtomicU64 = AtomicU64::new(0);

/// # Safety
/// Must only be called on DreamDaemon's game thread after `install` initializes
/// `STATE`.
unsafe fn state_mut() -> &'static mut DivisorTable {
	// SAFETY: single-threaded game-thread access, no reentrant borrows.
	unsafe {
		STATE
			.get()
			.expect("client_update_divisor state initialized")
			.get_mut()
	}
}

/// Bounds-checked lookup in `client_table_ptr[0..client_table_count]`.
///
/// # Safety
/// `table_ptr_addr` and `count_addr` point to live BYOND client table globals
/// and the caller is on the game thread.
unsafe fn lookup_client(table_ptr_addr: usize, count_addr: usize, slot: u16) -> Option<usize> {
	// SAFETY: bounds-checked against the `u16` client table high-water mark.
	unsafe {
		let count: u16 = read(count_addr);
		if slot >= count {
			return None;
		}
		let table: usize = read(table_ptr_addr);
		if table == 0 {
			return None;
		}
		let client: usize = read(table + 4 * usize::from(slot));
		(client != 0).then_some(client)
	}
}

/// Parses a DM `\ref[client]` string (`"[0x5000000]"`) into its `u16` slot id.
fn parse_client_ref(text: &str) -> Result<u16, String> {
	let Some(hex) = text.strip_prefix("[0x").and_then(|s| s.strip_suffix(']')) else {
		return Err(format!("{text:?} is not a \\ref"));
	};
	let raw = u32::from_str_radix(hex, 16).map_err(|_| format!("{text:?} is not a \\ref"))?;
	let tag = (raw >> 24) as u8;
	if tag != TAG_CLIENT {
		return Err(format!(
			"expected a /client \\ref (tag 0x{TAG_CLIENT:02x}), got tag 0x{tag:02x}"
		));
	}
	u16::try_from(raw & 0x00FF_FFFF).map_err(|_| format!("client id out of range in {text:?}"))
}

fn parse_divisor(text: &str) -> Result<u8, String> {
	match text.trim().parse::<u8>() {
		Ok(value @ 1..=u8::MAX) => Ok(value),
		_ => Err(format!(
			"divisor must be an integer in 1..=255, not {text:?}"
		)),
	}
}

#[unsafe(naked)]
unsafe extern "C" fn call_regparm2(_target: usize, _eax: usize, _edx: u32) -> i32 {
	// Tail-jump preserves SysV i386 `esp % 16 == 12` alignment for the callee.
	naked_asm!(
		"mov ecx, [esp + 4]",
		"mov eax, [esp + 8]",
		"mov edx, [esp + 12]",
		"jmp ecx",
	);
}

#[unsafe(naked)]
unsafe extern "C" fn trampoline_client_slot_init() {
	// Entry: `esp % 16 == 12`, `eax = client`, `dx = slot_id`.
	// `sub esp, 4` keeps `esp % 16 == 12` at `hook_client_slot_init` entry.
	naked_asm!(
		"sub esp, 4",
		"push edx",
		"push eax",
		"call {hook}",
		"add esp, 12",
		"ret",
		hook = sym hook_client_slot_init,
	);
}

unsafe extern "C" fn hook_client_slot_init(client: usize, slot_id: u32) -> i32 {
	// SAFETY: `client_slot_init` runs on the game thread after install.
	unsafe { state_mut().on_slot_init(slot_id as u16) };
	// SAFETY: trampoline stored before detour enabled.
	unsafe { call_regparm2(ORIG_CLIENT_SLOT_INIT.load(Relaxed), client, slot_id) }
}

unsafe extern "C" fn hook_client_divisor_msg(client_ptr: usize, client_divisor: u32) {
	// SAFETY: `client_ptr` is the live `Client *` returned by `client_by_index`
	// in case `0x17`, on the game thread.
	let slot = unsafe { read::<u16>(client_ptr + CLIENT_SLOT_ID_OFF) };
	let req = (client_divisor as u8).max(1);
	let (effective, overridden) = unsafe { state_mut().on_client_msg(slot, req) };
	unsafe { write::<u8>(client_ptr + CLIENT_UPDATE_DIVISOR_OFF, effective) };
	MSG_COUNT.fetch_add(1, Relaxed);
	if overridden {
		MSG_OVERRIDES.fetch_add(1, Relaxed);
	}
}

/// Builds the case `0x17` divisor-write stub on `stubs` and returns its entry.
///
/// Replaces `mov [ebx+90h], al` (6 bytes at `site + 0x19`) with a jump here.
/// Aligns `esp` to 16 bytes before calling `hook(ebx, al as u32)`, then jumps
/// to `resume_addr` (`site + 0x1F`, the `jmp epilogue`).
fn build_msg_write_stub(stubs: &mut StubPage, hook: usize, resume_addr: usize) -> usize {
	//   push ebp
	//   mov ebp, esp
	//   and esp, -16             ; esp % 16 == 0
	//   sub esp, 8               ; esp % 16 == 8
	//   movzx eax, al
	//   push eax                 ; arg1 = client_divisor (esp % 16 == 4)
	//   push ebx                 ; arg0 = client_ptr (esp % 16 == 0)
	//   mov eax, hook
	//   call eax                 ; callee enters with esp % 16 == 12
	//   mov esp, ebp
	//   pop ebp
	//   jmp resume_addr
	let hook_addr = (hook as u32).to_le_bytes();
	stubs.push(
		&[
			&[
				0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0, 0x83, 0xEC, 0x08, 0x0F, 0xB6, 0xC0, 0x50, 0x53,
				0xB8,
			],
			&hook_addr,
			&[0xFF, 0xD0, 0x89, 0xEC, 0x5D],
		],
		resume_addr,
	)
}

pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	if !switch_on("BYOND_SPEEDUPS_CLIENT_UPDATE_DIVISOR")? {
		return Ok(());
	}

	ctx.checked_byond("client_update_divisor")?;

	let client_table_ptr = ctx.resolve(CATALOG, "client_table_ptr")?;
	let client_table_count = ctx.resolve(SPEEDUPS_CATALOG, "client_table_count")?;
	let client_slot_init = ctx.resolve(SPEEDUPS_CATALOG, "client_slot_init")?;
	let msg_write_site = ctx.resolve(SPEEDUPS_CATALOG, "client_update_divisor_msg_write")?;

	expect_mask(client_slot_init, SLOT_INIT_ENTRY_MASK, "client_slot_init")?;
	expect_mask(
		msg_write_site,
		MSG_WRITE_SITE_MASK,
		"client_message_dispatch case 0x17",
	)?;

	ctx.pin_library()?;

	let _ = GLOBALS.set(Globals {
		client_table_ptr,
		client_table_count,
	});
	let _ = STATE.set(GameThreadCell::new(DivisorTable::new()));

	// Seed any clients already connected before `byond_speedups_init` ran so we
	// preserve an existing `0x17` request.
	// SAFETY: called on the game thread during install.
	unsafe {
		let count: u16 = read(client_table_count);
		let table = state_mut();
		for slot in 0..count {
			if let Some(client) = lookup_client(client_table_ptr, client_table_count, slot) {
				let live: u8 = read(client + CLIENT_UPDATE_DIVISOR_OFF);
				table.seed(slot, live);
			}
		}
	}

	let mut stubs = StubPage::new()?;
	let stub_start = build_msg_write_stub(
		&mut stubs,
		hook_client_divisor_msg as *const () as usize,
		msg_write_site + MSG_WRITE_RESUME_OFF,
	);
	stubs.finish()?;

	detour(
		client_slot_init,
		trampoline_client_slot_init as *const () as usize,
		&ORIG_CLIENT_SLOT_INIT,
		"client_slot_init",
	)?;
	write_rel32_branch(
		msg_write_site + MSG_WRITE_PATCH_OFF,
		JMP,
		stub_start,
		MSG_WRITE_PATCH_LEN,
	)?;

	INSTALLED.store(1, Relaxed);
	Ok(())
}

/// Drops any server-set floors on `world.Reboot()`, keeping each connected
/// client's own `0x17` request intact.
pub fn on_reboot() {
	if INSTALLED.load(Relaxed) == 0 || !on_game_thread() {
		return;
	}
	let Some(g) = GLOBALS.get() else {
		return;
	};
	// SAFETY: game thread only, outside `send_maps`.
	unsafe {
		let table = state_mut();
		table.clear_server_floors();
		let count: u16 = read(g.client_table_count);
		for slot in 0..count {
			if let Some(client) = lookup_client(g.client_table_ptr, g.client_table_count, slot) {
				write::<u8>(
					client + CLIENT_UPDATE_DIVISOR_OFF,
					table.effective_for(slot),
				);
			}
		}
	}
}

pub fn set_for_ref(client_ref: &str, divisor_text: &str) -> Result<(), String> {
	if INSTALLED.load(Relaxed) == 0 {
		return Err("client_update_divisor is not installed".to_owned());
	}
	if !on_game_thread() {
		return Err("client_update_divisor must be called on the game thread".to_owned());
	}
	let slot = parse_client_ref(client_ref)?;
	let divisor = parse_divisor(divisor_text)?;
	let g = GLOBALS
		.get()
		.ok_or_else(|| "client_update_divisor is not installed".to_owned())?;
	// SAFETY: game thread only; `lookup_client` bounds-checks against
	// `client_table_count` and checks for a non-null slot.
	let client = unsafe { lookup_client(g.client_table_ptr, g.client_table_count, slot) }
		.ok_or_else(|| format!("client slot {slot} is not connected"))?;
	let effective = unsafe { state_mut().set_server(slot, divisor) };
	unsafe { write::<u8>(client + CLIENT_UPDATE_DIVISOR_OFF, effective) };
	SET_COUNT.fetch_add(1, Relaxed);
	Ok(())
}

pub fn get_for_ref(client_ref: &str) -> Result<u8, String> {
	if INSTALLED.load(Relaxed) == 0 {
		return Err("client_update_divisor is not installed".to_owned());
	}
	if !on_game_thread() {
		return Err("client_update_divisor must be called on the game thread".to_owned());
	}
	let slot = parse_client_ref(client_ref)?;
	let g = GLOBALS
		.get()
		.ok_or_else(|| "client_update_divisor is not installed".to_owned())?;
	// SAFETY: game thread only; `lookup_client` bounds-checks against
	// `client_table_count` and checks for a non-null slot.
	let client = unsafe { lookup_client(g.client_table_ptr, g.client_table_count, slot) }
		.ok_or_else(|| format!("client slot {slot} is not connected"))?;
	Ok(unsafe { read::<u8>(client + CLIENT_UPDATE_DIVISOR_OFF) })
}

pub fn summary() -> String {
	format!(
		"client_update_divisor={} client_update_divisor_sets={} \
		 client_update_divisor_client_msgs={} client_update_divisor_client_overrides={}",
		INSTALLED.load(Relaxed),
		SET_COUNT.load(Relaxed),
		MSG_COUNT.load(Relaxed),
		MSG_OVERRIDES.load(Relaxed),
	)
}

#[cfg(test)]
mod tests {
	use super::{
		DivisorTable, build_msg_write_stub, call_regparm2, parse_client_ref, parse_divisor,
	};
	use crate::code::StubPage;
	use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic};
	use std::{
		arch::naked_asm,
		sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed},
	};

	static PROBE_CLIENT: AtomicUsize = AtomicUsize::new(0);
	static PROBE_DIVISOR: AtomicU32 = AtomicU32::new(0);

	#[unsafe(naked)]
	unsafe extern "C" fn aligned_msg_probe(_client: usize, _divisor: u32) {
		// Entry must satisfy SysV i386 `esp % 16 == 12`, so `sub esp, 0x1c`
		// lands on a 16-byte boundary for `movaps`.
		naked_asm!(
			"sub esp, 0x1c",
			"movaps [esp], xmm0",
			"mov eax, [esp + 0x20]",
			"mov [{client}], eax",
			"mov eax, [esp + 0x24]",
			"mov [{div}], eax",
			"add esp, 0x1c",
			"ret",
			client = sym PROBE_CLIENT,
			div = sym PROBE_DIVISOR,
		);
	}

	#[unsafe(naked)]
	unsafe extern "C" fn fake_resume() {
		naked_asm!("mov eax, 0x1337", "ret");
	}

	#[unsafe(naked)]
	unsafe extern "C" fn run_msg_stub(_stub: usize, _client: usize, _divisor: u32) -> u32 {
		// Deliberately misalign `esp` before entering the stub so the test
		// proves the stub aligns the stack itself.
		naked_asm!(
			"push ebx",
			"push ebp",
			"mov ebp, esp",
			"and esp, -16",
			"sub esp, 4",
			"mov ecx, [ebp + 12]",
			"mov ebx, [ebp + 16]",
			"mov eax, [ebp + 20]",
			"call ecx",
			"mov esp, ebp",
			"pop ebp",
			"pop ebx",
			"ret",
		);
	}

	#[unsafe(naked)]
	unsafe extern "C" fn aligned_regparm2_probe() -> i32 {
		naked_asm!(
			"sub esp, 0x1c",
			"movaps [esp], xmm0",
			"mov [{client}], eax",
			"mov [{div}], edx",
			"add esp, 0x1c",
			"mov eax, 42",
			"ret",
			client = sym PROBE_CLIENT,
			div = sym PROBE_DIVISOR,
		);
	}

	#[test]
	fn parses_client_refs_and_rejects_other_tags() {
		assert_eq!(parse_client_ref("[0x5000000]").unwrap(), 0);
		assert_eq!(parse_client_ref("[0x500002a]").unwrap(), 0x2a);
		assert_eq!(parse_client_ref("[0x500FFFF]").unwrap(), u16::MAX);

		assert!(parse_client_ref("[0x3000001]").is_err());
		assert!(parse_client_ref("[0x2000000]").is_err());
		assert!(parse_client_ref("[0x5010000]").is_err());
		assert!(parse_client_ref("0x5000000").is_err());
		assert!(parse_client_ref("").is_err());
	}

	#[test]
	fn parses_valid_divisors_and_rejects_zero_or_overflow() {
		assert_eq!(parse_divisor("1").unwrap(), 1);
		assert_eq!(parse_divisor("2").unwrap(), 2);
		assert_eq!(parse_divisor(" 255 ").unwrap(), 255);

		assert!(parse_divisor("0").is_err());
		assert!(parse_divisor("-1").is_err());
		assert!(parse_divisor("256").is_err());
		assert!(parse_divisor("2.5").is_err());
		assert!(parse_divisor("").is_err());
	}

	#[test]
	fn divisor_table_preserves_client_request_and_resets_on_slot_init() {
		let mut table = DivisorTable::new();
		assert_eq!(table.effective_for(3), 1);

		assert_eq!(table.set_server(3, 2), 2);
		// Client asking for 1 must not drop below our server floor of 2.
		assert_eq!(table.on_client_msg(3, 1), (2, true));
		// Client asking for 4 wins because we never send faster than requested.
		assert_eq!(table.on_client_msg(3, 4), (4, false));
		// Dropping server floor back to 1 restores the client's 4.
		assert_eq!(table.set_server(3, 1), 4);
		assert_eq!(table.on_client_msg(3, 1), (1, false));

		// Reboot drops server floors but keeps the client's own request.
		assert_eq!(table.set_server(3, 5), 5);
		assert_eq!(table.on_client_msg(3, 3), (5, true));
		table.clear_server_floors();
		assert_eq!(table.effective_for(3), 3);

		// Slot re-init resets both server and client state for the new session.
		assert_eq!(table.set_server(3, 6), 6);
		table.on_slot_init(3);
		assert_eq!(table.effective_for(3), 1);
		assert_eq!(table.on_client_msg(3, 1), (1, false));
	}

	#[test]
	fn msg_write_stub_decodes_and_targets_resume() {
		let hook = 0x1234_5678usize;
		let resume = 0x0035_C55Busize;
		let mut stubs = StubPage::new().expect("stub page");
		let start = build_msg_write_stub(&mut stubs, hook, resume);
		let mut decoder = Decoder::with_ip(32, stubs.bytes(), start as u64, DecoderOptions::NONE);
		let mut jmps = Vec::new();
		while decoder.can_decode() {
			let insn = decoder.decode();
			assert_ne!(insn.code(), Code::INVALID, "invalid instruction in stub");
			if insn.mnemonic() == Mnemonic::Jmp {
				jmps.push(insn.near_branch_target());
			}
		}
		assert_eq!(jmps, vec![resume as u64]);
	}

	#[test]
	fn msg_write_stub_aligns_stack_and_passes_client_and_divisor() {
		let mut stubs = StubPage::new().expect("stub page");
		let start = build_msg_write_stub(
			&mut stubs,
			aligned_msg_probe as *const () as usize,
			fake_resume as *const () as usize,
		);
		stubs.finish().expect("make stub executable");

		PROBE_CLIENT.store(0, Relaxed);
		PROBE_DIVISOR.store(0, Relaxed);
		// Put junk in upper bytes of eax so we also prove `movzx eax, al`.
		let ret = unsafe { run_msg_stub(start, 0xCAFE_BABE, 0xDEAD_BE05) };
		assert_eq!(ret, 0x1337);
		assert_eq!(PROBE_CLIENT.load(Relaxed), 0xCAFE_BABE);
		assert_eq!(PROBE_DIVISOR.load(Relaxed), 5);
	}

	#[test]
	fn call_regparm2_aligns_stack_and_forwards_registers() {
		PROBE_CLIENT.store(0, Relaxed);
		PROBE_DIVISOR.store(0, Relaxed);
		let ret = unsafe {
			call_regparm2(
				aligned_regparm2_probe as *const () as usize,
				0x1122_3344,
				0x0007,
			)
		};
		assert_eq!(ret, 42);
		assert_eq!(PROBE_CLIENT.load(Relaxed), 0x1122_3344);
		assert_eq!(PROBE_DIVISOR.load(Relaxed), 7);
	}
}
