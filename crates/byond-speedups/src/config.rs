// SPDX-License-Identifier: MPL-2.0

//! Optional `byond-runtime.toml` loader for `[speedups]` patch switches.
//!
//! Precedence is environment variable > `byond-runtime.toml` > default (`on`).
//! A missing file is ignored; a malformed file or unknown key is an error.

use crate::code::Mode;
use serde::{
	Deserialize, Deserializer,
	de::{self, Visitor},
};
use std::{fmt, fs, io, path::Path, sync::OnceLock};

const FILE_NAME: &str = "byond-runtime.toml";

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RuntimeConfig {
	#[serde(default)]
	speedups: SpeedupsConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct SpeedupsConfig {
	refcount_split_loads: Option<SwitchValue>,
	var_read_split_loads: Option<SwitchValue>,
	integer_truth_test: Option<SwitchValue>,
	hub_socket_guard: Option<SwitchValue>,
	turf_var_tail_insert: Option<SwitchValue>,
	icon_frame_share: Option<SwitchValue>,
	client_update_divisor: Option<SwitchValue>,
	string_hash: Option<ModeValue>,
	string_rebuild: Option<ModeValue>,
	map_seen_sweep: Option<ModeValue>,
	map_unchanged_check: Option<ModeValue>,
	map_track_index: Option<ModeValue>,
	map_walk_starts: Option<ModeValue>,
	map_turf_prefetch: Option<ModeValue>,
	map_message_pool_reuse: Option<ModeValue>,
	map_hud_sync: Option<ModeValue>,
	map_image_vis_skip: Option<ModeValue>,
	loc_list_index: Option<ModeValue>,
	proc_name_lookup: Option<ModeValue>,
	procshare: Option<ModeValue>,
	pathfind: Option<ModeValue>,
	sight_cache: Option<ModeValue>,
	overlay_batch: Option<ModeValue>,
	icon_blend: Option<ModeValue>,
	icon_cache: Option<ModeValue>,
	icon_cache_mb: Option<u32>,
	icon_color: Option<ModeValue>,
	icon_extract: Option<ModeValue>,
	icon_read: Option<ModeValue>,
	icon_rsc: Option<ModeValue>,
	text_ci: Option<ModeValue>,
	turf_slot_hash: Option<ModeValue>,
	appearance_hash: Option<ModeValue>,
	client_notify: Option<ModeValue>,
	scan_mem: Option<ModeValue>,
	zlib: Option<ModeValue>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SwitchValue(bool);

impl<'de> Deserialize<'de> for SwitchValue {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
		struct SwitchVisitor;

		impl Visitor<'_> for SwitchVisitor {
			type Value = SwitchValue;

			fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
				f.write_str("a boolean or \"on\" / \"off\"")
			}

			fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
				Ok(SwitchValue(value))
			}

			fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
				match value {
					"on" => Ok(SwitchValue(true)),
					"off" => Ok(SwitchValue(false)),
					other => Err(E::invalid_value(de::Unexpected::Str(other), &self)),
				}
			}
		}

		deserializer.deserialize_any(SwitchVisitor)
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ModeValue(Mode);

impl<'de> Deserialize<'de> for ModeValue {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
		struct ModeVisitor;

		impl Visitor<'_> for ModeVisitor {
			type Value = ModeValue;

			fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
				f.write_str("a boolean or \"on\" / \"check\" / \"off\"")
			}

			fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
				Ok(ModeValue(if value { Mode::On } else { Mode::Off }))
			}

			fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
				match value {
					"on" => Ok(ModeValue(Mode::On)),
					"check" => Ok(ModeValue(Mode::Check)),
					"off" => Ok(ModeValue(Mode::Off)),
					other => Err(E::invalid_value(de::Unexpected::Str(other), &self)),
				}
			}
		}

		deserializer.deserialize_any(ModeVisitor)
	}
}

impl SpeedupsConfig {
	pub(crate) fn switch_on(&self, env_var: &str) -> Option<bool> {
		let value = match env_var {
			"BYOND_SPEEDUPS_REFCOUNT_SPLIT_LOADS" => self.refcount_split_loads,
			"BYOND_SPEEDUPS_VAR_READ_SPLIT_LOADS" => self.var_read_split_loads,
			"BYOND_SPEEDUPS_INTEGER_TRUTH_TEST" => self.integer_truth_test,
			"BYOND_SPEEDUPS_HUB_SOCKET_GUARD" => self.hub_socket_guard,
			"BYOND_SPEEDUPS_TURF_VAR_TAIL_INSERT" => self.turf_var_tail_insert,
			"BYOND_SPEEDUPS_ICON_FRAME_SHARE" => self.icon_frame_share,
			"BYOND_SPEEDUPS_CLIENT_UPDATE_DIVISOR" => self.client_update_divisor,
			_ => None,
		};
		value.map(|v| v.0)
	}

	pub(crate) fn mode(&self, env_var: &str) -> Option<Mode> {
		let value = match env_var {
			"BYOND_SPEEDUPS_STRING_HASH" => self.string_hash,
			"BYOND_SPEEDUPS_STRING_REBUILD" => self.string_rebuild,
			"BYOND_SPEEDUPS_MAP_SEEN_SWEEP" => self.map_seen_sweep,
			"BYOND_SPEEDUPS_MAP_UNCHANGED_CHECK" => self.map_unchanged_check,
			"BYOND_SPEEDUPS_MAP_TRACK_INDEX" => self.map_track_index,
			"BYOND_SPEEDUPS_MAP_WALK_STARTS" => self.map_walk_starts,
			"BYOND_SPEEDUPS_MAP_TURF_PREFETCH" => self.map_turf_prefetch,
			"BYOND_SPEEDUPS_MAP_MESSAGE_POOL_REUSE" => self.map_message_pool_reuse,
			"BYOND_SPEEDUPS_MAP_HUD_SYNC" => self.map_hud_sync,
			"BYOND_SPEEDUPS_MAP_IMAGE_VIS_SKIP" => self.map_image_vis_skip,
			"BYOND_SPEEDUPS_LOC_LIST_INDEX" => self.loc_list_index,
			"BYOND_SPEEDUPS_PROC_NAME_LOOKUP" => self.proc_name_lookup,
			"BYOND_SPEEDUPS_PROCSHARE" => self.procshare,
			"BYOND_SPEEDUPS_PATHFIND" => self.pathfind,
			"BYOND_SPEEDUPS_SIGHT_CACHE" => self.sight_cache,
			"BYOND_SPEEDUPS_OVERLAY_BATCH" => self.overlay_batch,
			"BYOND_SPEEDUPS_ICON_BLEND" => self.icon_blend,
			"BYOND_SPEEDUPS_ICON_CACHE" => self.icon_cache,
			"BYOND_SPEEDUPS_ICON_COLOR" => self.icon_color,
			"BYOND_SPEEDUPS_ICON_EXTRACT" => self.icon_extract,
			"BYOND_SPEEDUPS_ICON_READ" => self.icon_read,
			"BYOND_SPEEDUPS_ICON_RSC" => self.icon_rsc,
			"BYOND_SPEEDUPS_TEXT_CI" => self.text_ci,
			"BYOND_SPEEDUPS_TURF_SLOT_HASH" => self.turf_slot_hash,
			"BYOND_SPEEDUPS_APPEARANCE_HASH" => self.appearance_hash,
			"BYOND_SPEEDUPS_CLIENT_NOTIFY" => self.client_notify,
			"BYOND_SPEEDUPS_SCAN_MEM" => self.scan_mem,
			"BYOND_SPEEDUPS_ZLIB" => self.zlib,
			_ => None,
		};
		value.map(|v| v.0)
	}
}

pub(crate) fn load() -> Result<&'static SpeedupsConfig, String> {
	static CONFIG: OnceLock<Result<SpeedupsConfig, String>> = OnceLock::new();
	match CONFIG.get_or_init(|| load_from_path(Path::new(FILE_NAME))) {
		Ok(cfg) => Ok(cfg),
		Err(err) => Err(err.clone()),
	}
}

fn load_from_path(path: &Path) -> Result<SpeedupsConfig, String> {
	let text = match fs::read_to_string(path) {
		Ok(text) => text,
		Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(SpeedupsConfig::default()),
		Err(err) => return Err(format!("{}: {err}", path.display())),
	};
	parse_toml(&text).map_err(|err| format!("{}: {err}", path.display()))
}

fn parse_toml(text: &str) -> Result<SpeedupsConfig, toml::de::Error> {
	let root: RuntimeConfig = toml::from_str(text)?;
	Ok(root.speedups)
}

pub(crate) fn resolve_switch_on(
	var: &str,
	env_val: Option<&str>,
	cfg: &SpeedupsConfig,
) -> Result<bool, String> {
	match env_val {
		Some("on") => Ok(true),
		Some("off") => Ok(false),
		Some("") | None => Ok(cfg.switch_on(var).unwrap_or(true)),
		Some(other) => Err(format!("{var} must be on or off, not {other:?}")),
	}
}

pub(crate) fn resolve_mode_with_default(
	var: &str,
	env_val: Option<&str>,
	cfg: &SpeedupsConfig,
	default: Mode,
) -> Result<Mode, String> {
	match env_val {
		Some("on") => Ok(Mode::On),
		Some("check") => Ok(Mode::Check),
		Some("off") => Ok(Mode::Off),
		Some("") | None => Ok(cfg.mode(var).unwrap_or(default)),
		Some(other) => Err(format!("{var} must be on, check or off, not {other:?}")),
	}
}

pub(crate) fn resolve_u32_range(
	var: &str,
	env_val: Option<&str>,
	toml_val: Option<u32>,
	default: u32,
	min: u32,
	max: u32,
) -> Result<u32, String> {
	let parsed = match env_val {
		Some("") | None => toml_val.unwrap_or(default),
		Some(raw) => raw
			.parse::<u32>()
			.map_err(|_| format!("{var} must be an integer in {min}..={max}, not {raw:?}"))?,
	};
	if !(min..=max).contains(&parsed) {
		return Err(format!("{var} must be in {min}..={max}, not {parsed}"));
	}
	Ok(parsed)
}

pub(crate) fn icon_cache_mb(default: u32, min: u32, max: u32) -> Result<u32, String> {
	let cfg = load()?;
	let env_val = std::env::var("BYOND_SPEEDUPS_ICON_CACHE_MB").ok();
	resolve_u32_range(
		"BYOND_SPEEDUPS_ICON_CACHE_MB",
		env_val.as_deref(),
		cfg.icon_cache_mb,
		default,
		min,
		max,
	)
}

#[cfg(test)]
mod tests {
	use super::{
		SpeedupsConfig, load_from_path, parse_toml, resolve_mode_with_default, resolve_switch_on,
		resolve_u32_range,
	};
	use crate::code::Mode;
	use std::path::Path;

	fn resolve_mode(
		var: &str,
		env_val: Option<&str>,
		cfg: &SpeedupsConfig,
	) -> Result<Mode, String> {
		resolve_mode_with_default(var, env_val, cfg, Mode::On)
	}

	#[test]
	fn missing_file_uses_defaults() {
		let cfg = load_from_path(Path::new("nonexistent-byond-runtime-config.toml")).unwrap();
		assert!(resolve_switch_on("BYOND_SPEEDUPS_HUB_SOCKET_GUARD", None, &cfg).unwrap());
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_PROCSHARE", None, &cfg).unwrap(),
			Mode::On
		);
		assert_eq!(
			resolve_mode_with_default("BYOND_SPEEDUPS_SCAN_MEM", None, &cfg, Mode::Off).unwrap(),
			Mode::Off
		);
	}

	#[test]
	fn parses_kebab_case_switches_and_ignores_tracy_section() {
		let cfg = parse_toml(
			r#"
			[tracy]
			clock = "os"

			[speedups]
			hub-socket-guard = false
			refcount-split-loads = "off"
			integer-truth-test = true
			client-update-divisor = "off"
			procshare = "off"
			map-track-index = "check"
			turf-slot-hash = false
			sight-cache = true
			string-hash = "check"
			scan-mem = "check"
			icon-cache = "check"
			icon-cache-mb = 128
			icon-read = "check"
			zlib = "off"
			"#,
		)
		.unwrap();

		assert!(!resolve_switch_on("BYOND_SPEEDUPS_HUB_SOCKET_GUARD", None, &cfg).unwrap());
		assert!(!resolve_switch_on("BYOND_SPEEDUPS_REFCOUNT_SPLIT_LOADS", None, &cfg).unwrap());
		assert!(resolve_switch_on("BYOND_SPEEDUPS_INTEGER_TRUTH_TEST", None, &cfg).unwrap());
		assert!(!resolve_switch_on("BYOND_SPEEDUPS_CLIENT_UPDATE_DIVISOR", None, &cfg).unwrap());
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_PROCSHARE", None, &cfg).unwrap(),
			Mode::Off
		);
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_MAP_TRACK_INDEX", None, &cfg).unwrap(),
			Mode::Check
		);
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_TURF_SLOT_HASH", None, &cfg).unwrap(),
			Mode::Off
		);
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_SIGHT_CACHE", None, &cfg).unwrap(),
			Mode::On
		);
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_STRING_HASH", None, &cfg).unwrap(),
			Mode::Check
		);
		assert_eq!(
			resolve_mode_with_default("BYOND_SPEEDUPS_SCAN_MEM", None, &cfg, Mode::Off).unwrap(),
			Mode::Check
		);
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_ICON_CACHE", None, &cfg).unwrap(),
			Mode::Check
		);
		assert_eq!(
			resolve_u32_range(
				"BYOND_SPEEDUPS_ICON_CACHE_MB",
				None,
				cfg.icon_cache_mb,
				96,
				1,
				512
			)
			.unwrap(),
			128
		);
		assert_eq!(
			resolve_u32_range(
				"BYOND_SPEEDUPS_ICON_CACHE_MB",
				Some("64"),
				cfg.icon_cache_mb,
				96,
				1,
				512
			)
			.unwrap(),
			64
		);
		assert_eq!(
			resolve_u32_range(
				"BYOND_SPEEDUPS_ICON_CACHE_MB",
				Some(""),
				cfg.icon_cache_mb,
				96,
				1,
				512
			)
			.unwrap(),
			128
		);
		assert!(
			resolve_u32_range("BYOND_SPEEDUPS_ICON_CACHE_MB", Some("0"), None, 96, 1, 512).is_err()
		);
		assert!(
			resolve_u32_range(
				"BYOND_SPEEDUPS_ICON_CACHE_MB",
				Some("999"),
				None,
				96,
				1,
				512
			)
			.is_err()
		);
		assert!(
			resolve_u32_range(
				"BYOND_SPEEDUPS_ICON_CACHE_MB",
				Some("abc"),
				None,
				96,
				1,
				512
			)
			.is_err()
		);
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_ICON_READ", None, &cfg).unwrap(),
			Mode::Check
		);
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_ZLIB", None, &cfg).unwrap(),
			Mode::Off
		);
	}

	#[test]
	fn env_overrides_toml() {
		let cfg = parse_toml(
			r#"
			[speedups]
			hub-socket-guard = false
			procshare = "off"
			"#,
		)
		.unwrap();

		assert!(resolve_switch_on("BYOND_SPEEDUPS_HUB_SOCKET_GUARD", Some("on"), &cfg).unwrap());
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_PROCSHARE", Some("check"), &cfg).unwrap(),
			Mode::Check
		);
		// empty env falls back to toml
		assert!(!resolve_switch_on("BYOND_SPEEDUPS_HUB_SOCKET_GUARD", Some(""), &cfg).unwrap());
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_PROCSHARE", Some(""), &cfg).unwrap(),
			Mode::Off
		);
	}

	#[test]
	fn ignores_unknown_keys_and_rejects_bad_values() {
		let cfg =
			parse_toml("[speedup]\nprocshare = false\n[speedups]\nfuture-flag = true\n").unwrap();
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_PROCSHARE", None, &cfg).unwrap(),
			Mode::On
		);
		assert!(parse_toml("[speedups]\nhub-socket-guard = \"check\"\n").is_err());
		assert!(parse_toml("[speedups]\nprocshare = \"maybe\"\n").is_err());
		assert!(
			resolve_mode(
				"BYOND_SPEEDUPS_PROCSHARE",
				Some("bogus"),
				&SpeedupsConfig::default()
			)
			.is_err()
		);
	}
}
