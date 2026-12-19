//! Main / HIP-3 per-DEX state envelope and `limits` / `schema` / `state` codecs.
//!
//! Anchored to node #115 evidence packets:
//! - `research/work-items/dex-registry-main-hip3-state-codec-115` (`0x2bc2700`, `0x2b94d80`)
//! - `research/work-items/dex-registry-hip3-limits-schema-state-115` (`0x2bc1190`, `0x2bc17c0`, `0x2bc0900`)
//! - `research/work-items/dex-registry-hip3-subrecord-helpers-115` (`0x2ce96a0`, `0x2ce6f90`, `0x2cea920`)
//! - `src/node115-hip3-disabled-record` (`0x2bc06a0`)
//! - `src/node115-hip3-disabled-state-codec`

use std::num::NonZeroU64;

use std::collections::{BTreeMap, BTreeSet};

use node115_hip3_disabled_record::{
    encode as encode_state_record, DisabledState as RecordDisabledState, Mode as RecordMode,
    Record as StateRecord, Timestamp,
};
use node115_hip3_disabled_state_codec::DisabledState;

use crate::{
    format_address_hex, msgpack,
    sub_deployers::{SetSubDeployersError, SubDeployerChange, SubDeployers},
    Address,
};

/// Serialization layout flag (`+0x1b` on the rmp-serde writer):
/// `false` (`0`) = compact array, `true` (`1`) = named map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireMode {
    Array,
    Map,
}

impl WireMode {
    const fn is_map(self) -> bool {
        matches!(self, Self::Map)
    }

    const fn record_mode(self) -> RecordMode {
        match self {
            Self::Array => RecordMode::Array,
            Self::Map => RecordMode::Map,
        }
    }
}

/// Top-level per-DEX kind tag observed in exact-name visitor `0x2b94d80`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DexKind {
    Main = 0,
    Hip3 = 1,
}

impl DexKind {
    /// Exact 4-byte case-sensitive variant visitor from `0x2b94d80` / `0x4440220` / `0x5469f10`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Main" => Some(Self::Main),
            "Hip3" => Some(Self::Hip3),
            _ => None,
        }
    }

    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Main => "Main",
            Self::Hip3 => "Hip3",
        }
    }

    /// Tagged visitor word observed at `0x2b94d96` (`0x0009` for `Main`, `0x0109` for `Hip3`).
    pub const fn visitor_result_word(self) -> u16 {
        0x0009 | ((self as u16) << 8)
    }
}

/// HIP-3 `limits` record (6 fields in exact `0x2bc1190` wire order).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hip3Limits {
    pub total_oi_cap2: u64,
    pub oi_sz_cap_per_perp: u64,
    pub max_transfer_ntl2: u64,
    pub max_under_initial_margin_transfer_ntl2: u64,
    /// The #115 JSON decoder rejects zero (`0x1e3e440`, "a nonzero u64").
    pub daily_px_range: NonZeroU64,
    pub max_n_users_with_positions: u64,
}

impl Hip3Limits {
    /// Encodes `limits` in exact node #115 MessagePack wire order (`0x86` map / `0x96` array).
    pub fn encode_msgpack(&self, mode: WireMode, out: &mut Vec<u8>) {
        let map = mode.is_map();
        out.push(if map { 0x86 } else { 0x96 });
        if map {
            msgpack::write_str(out, b"total_oi_cap2");
        }
        msgpack::write_u64(out, self.total_oi_cap2);
        if map {
            msgpack::write_str(out, b"oi_sz_cap_per_perp");
        }
        msgpack::write_u64(out, self.oi_sz_cap_per_perp);
        if map {
            msgpack::write_str(out, b"max_transfer_ntl2");
        }
        msgpack::write_u64(out, self.max_transfer_ntl2);
        if map {
            msgpack::write_str(out, b"max_under_initial_margin_transfer_ntl2");
        }
        msgpack::write_u64(out, self.max_under_initial_margin_transfer_ntl2);
        if map {
            msgpack::write_str(out, b"daily_px_range");
        }
        msgpack::write_u64(out, self.daily_px_range.get());
        if map {
            msgpack::write_str(out, b"max_n_users_with_positions");
        }
        msgpack::write_u64(out, self.max_n_users_with_positions);
    }
}

/// HIP-3 `schema` record (7 fields in exact `0x2bc17c0` wire order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hip3Schema {
    pub name: String,
    pub full_name: String,
    pub deployer: Address,
    pub oracle_updater: Option<Address>,
    pub fee_recipient: Option<Address>,
    /// Asset key to open-interest cap. #115 holds both as qwords: 16-byte
    /// ring slots read at +0 and +8, B-tree keys at stride 8 (see
    /// `research/work-items/RE-007-node115-oi-state-emulation`).
    pub asset_to_oi_cap: BTreeMap<u64, u64>,
    pub sub_deployers: SubDeployers,
}

impl Hip3Schema {
    /// Encodes `schema` in exact node #115 MessagePack wire order (`0x87` map / `0x97` array).
    pub fn encode_msgpack(&self, mode: WireMode, out: &mut Vec<u8>) {
        let map = mode.is_map();
        out.push(if map { 0x87 } else { 0x97 });

        if map {
            msgpack::write_str(out, b"name");
        }
        msgpack::write_str(out, self.name.as_bytes());

        if map {
            msgpack::write_str(out, b"full_name");
        }
        msgpack::write_str(out, self.full_name.as_bytes());

        if map {
            msgpack::write_str(out, b"deployer");
        }
        msgpack::write_str(out, format_address_hex(&self.deployer).as_bytes());

        if map {
            msgpack::write_str(out, b"oracle_updater");
        }
        encode_opt_address(self.oracle_updater, out);

        if map {
            msgpack::write_str(out, b"fee_recipient");
        }
        encode_opt_address(self.fee_recipient, out);

        if map {
            msgpack::write_str(out, b"asset_to_oi_cap");
        }
        encode_oi_cap_pairs(&self.asset_to_oi_cap, out);

        if map {
            msgpack::write_str(out, b"sub_deployers");
        }
        self.sub_deployers.encode_msgpack(out);
    }
}

/// Field identifier of the HIP-3 `schema` record when it is read back, as the
/// five #115 field visitors `0x2b949e0`, `0x2b94b40`, `0x443fe60`, `0x443ffc0`
/// and `0x5469cd0` return it (packet
/// `research/work-items/RE-007-i3920-hip3-schema-field-visitors`). Names are
/// compared byte for byte and case-sensitively. `override_fee_recipient` is a
/// second spelling of `fee_recipient`; the writer only emits `fee_recipient`.
/// Every other name is `Ignored`: an unknown key does not fail the read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Hip3SchemaField {
    Name = 0,
    FullName = 1,
    Deployer = 2,
    OracleUpdater = 3,
    FeeRecipient = 4,
    AssetToOiCap = 5,
    SubDeployers = 6,
    Ignored = 7,
}

impl Hip3SchemaField {
    /// The visitor body: dispatch on the length, then compare every byte.
    pub fn from_name(name: &[u8]) -> Self {
        match name {
            b"name" => Self::Name,
            b"full_name" => Self::FullName,
            b"deployer" => Self::Deployer,
            b"oracle_updater" => Self::OracleUpdater,
            b"fee_recipient" | b"override_fee_recipient" => Self::FeeRecipient,
            b"asset_to_oi_cap" => Self::AssetToOiCap,
            b"sub_deployers" => Self::SubDeployers,
            _ => Self::Ignored,
        }
    }

    /// The two result bytes as a little-endian word: the Ok discriminant
    /// (`0x00` in the JSON copies `0x2b949e0`/`0x443fe60`, `0x09` in the
    /// MessagePack copies `0x2b94b40`/`0x443ffc0`/`0x5469cd0`), then the index.
    /// The visitors have no error path.
    pub const fn visitor_result_word(self, mode: FieldVisitorMode) -> u16 {
        let ok = match mode {
            FieldVisitorMode::Json => 0x00,
            FieldVisitorMode::MessagePack => 0x09,
        };
        ok | ((self as u16) << 8)
    }
}

/// Which deserializer a field visitor copy returns into. `MessagePack`: the
/// caller of `0x2b94b40` is the rmp-serde `Hip3Schema` reader `0x1af49d0`.
/// `Json` is inferred: the caller of `0x2b949e0` (`0x1f69af0`) reads the key
/// as a string first and tests byte 0 against 1 for `Err`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldVisitorMode {
    Json,
    MessagePack,
}

/// `asset_to_oi_cap` as node #115 writes it: the map loop `0x2202220` emits an
/// array header (`0x25e7c10`), never a map header, and each entry writer
/// `0x22877f0` emits `0x92` followed by the key and the value, each an unsigned
/// integer read as a full qword. Entries are written in ascending key order here;
/// the native ring-buffer form keeps its own order. See
/// `research/work-items/RE-007-node115-hip3-oi-cap-pairs` and, for the emulated
/// bytes of `0x2ce96a0` with keys up to 2^64 - 1,
/// `research/work-items/RE-007-node115-oi-state-emulation`.
fn encode_oi_cap_pairs(caps: &BTreeMap<u64, u64>, out: &mut Vec<u8>) {
    encode_uint_pairs(caps.iter().map(|(&asset, &cap)| (asset, cap)), out);
}

/// The pair loop `0x2202220` with entry writer `0x22877f0`: an array header,
/// then `0x92`, the key and the value of each entry, both unsigned integers.
pub fn encode_uint_pairs(pairs: impl ExactSizeIterator<Item = (u64, u64)>, out: &mut Vec<u8>) {
    msgpack::write_array_len(out, pairs.len());
    for (key, value) in pairs {
        msgpack::write_array_len(out, 2);
        msgpack::write_u64(out, key);
        msgpack::write_u64(out, value);
    }
}

/// The pair loop `0x2251960` (the code of `0x2202220` with another entry
/// writer) and entry writer `0x22896e0`: `0x92`, the key as an unsigned
/// integer, then the value through the signed writer `0x25e8e80`.
fn encode_uint_int_pairs(pairs: &[(u64, i64)], out: &mut Vec<u8>) {
    msgpack::write_array_len(out, pairs.len());
    for &(key, value) in pairs {
        msgpack::write_array_len(out, 2);
        msgpack::write_u64(out, key);
        msgpack::write_i64(out, value);
    }
}

/// `reset_recent_oi_bucket_guard` of the `Main` arm (value+0x48), written by
/// `0x2c7dea0` as a two-field struct: `last_bucket` from guard+0x8, then
/// `bucket_millis` from guard+0x0, each an unsigned integer. The header byte is
/// `0x82` in map mode and `0x92` in array mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecentOiBucketGuard {
    pub last_bucket: u64,
    pub bucket_millis: u64,
}

impl RecentOiBucketGuard {
    pub fn encode_msgpack(&self, mode: WireMode, out: &mut Vec<u8>) {
        let map = mode.is_map();
        out.push(if map { 0x82 } else { 0x92 });
        if map {
            msgpack::write_str(out, b"last_bucket");
        }
        msgpack::write_u64(out, self.last_bucket);
        if map {
            msgpack::write_str(out, b"bucket_millis");
        }
        msgpack::write_u64(out, self.bucket_millis);
    }
}

/// `Hip3ApprovedUserState`: the name and the field table `r`, `b` are paired in
/// the JSON reader `0x22aa770`. `0x2bc5410` writes only the flags that are set,
/// and counts only those in the header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hip3ApprovedUserState {
    pub r: bool,
    pub b: bool,
}

impl Hip3ApprovedUserState {
    pub fn encode_msgpack(&self, mode: WireMode, out: &mut Vec<u8>) {
        let map = mode.is_map();
        out.push(if map { 0x80 } else { 0x90 } | (self.r as u8 + self.b as u8));
        for (set, key) in [(self.r, b"r"), (self.b, b"b")] {
            if set {
                if map {
                    msgpack::write_str(out, key);
                }
                out.push(0xc3); // msgpack true
            }
        }
    }
}

/// `Hip3StarState`, written by `0x2bc33c0` and `0x2bc37a0`. An empty field is
/// omitted and not counted in the header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hip3StarState {
    /// Wire name `as`: address to an optional record, nil when absent.
    pub approved: BTreeMap<Address, Option<Hip3ApprovedUserState>>,
    /// Wire name `mes`: pairs of unsigned integers (pair writer `0x2289350`).
    pub mes: BTreeMap<u64, u64>,
}

impl Hip3StarState {
    pub fn encode_msgpack(&self, mode: WireMode, out: &mut Vec<u8>) {
        let map = mode.is_map();
        let fields = !self.approved.is_empty() as u8 + !self.mes.is_empty() as u8;
        out.push(if map { 0x80 } else { 0x90 } | fields);
        if !self.approved.is_empty() {
            if map {
                msgpack::write_str(out, b"as");
            }
            msgpack::write_array_len(out, self.approved.len());
            for (user, state) in &self.approved {
                msgpack::write_array_len(out, 2);
                msgpack::write_str(out, format_address_hex(user).as_bytes());
                match state {
                    Some(s) => s.encode_msgpack(mode, out),
                    None => out.push(0xc0), // msgpack nil
                }
            }
        }
        if !self.mes.is_empty() {
            if map {
                msgpack::write_str(out, b"mes");
            }
            encode_uint_pairs(self.mes.iter().map(|(&k, &v)| (k, v)), out);
        }
    }
}

fn encode_opt_address(addr: Option<Address>, out: &mut Vec<u8>) {
    match addr {
        Some(a) => msgpack::write_str(out, format_address_hex(&a).as_bytes()),
        None => out.push(0xc0), // msgpack nil
    }
}

/// Converts between `node115-hip3-disabled-state-codec` and `node115-hip3-disabled-record`.
pub const fn to_record_disabled_state(s: DisabledState) -> RecordDisabledState {
    match s {
        DisabledState::Na => RecordDisabledState::Na,
        DisabledState::UserDisabled => RecordDisabledState::UserDisabled,
        DisabledState::ValidatorDisabled => RecordDisabledState::ValidatorDisabled,
        DisabledState::M => RecordDisabledState::M,
    }
}

/// HIP-3 `state` record (5 fields in exact `0x2bc0900` / `0x2bc06a0` wire order).
#[derive(Clone, Copy, Debug)]
pub struct Hip3State {
    pub last_settlement_time: Timestamp,
    pub deploy_time: Timestamp,
    pub n_reserve_deployments_used: u64,
    pub disabled_state: DisabledState,
    pub m: bool,
}

/// Results of the selected quote-token migration state gate, after the parent
/// action has admitted and selected the HIP-3 row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationError<E> {
    /// The separate serialized `m` byte was set (native status 0x156).
    Marked,
    Operation(E),
}

/// Access to the staged row during the downstream migration operation.
/// The operation can inspect both migration control fields and update unrelated
/// state fields. Only the migration gate can write the control fields.
///
/// ```compile_fail,E0594
/// use dex_registry::schema::Hip3State;
/// use dex_registry::disabled_state_codec::DisabledState;
/// fn overwrite_tag(row: &mut Hip3State) {
///     let _ = row.run_quote_token_migration(|staged| {
///         staged.state().disabled_state = DisabledState::Na;
///         Ok::<_, ()>(())
///     });
/// }
/// ```
///
/// ```compile_fail,E0594
/// use dex_registry::schema::Hip3State;
/// fn overwrite_marker(row: &mut Hip3State) {
///     let _ = row.run_quote_token_migration(|staged| {
///         staged.state().m = true;
///         Err::<(), _>(())
///     });
/// }
/// ```
pub struct MigrationRow<'a> {
    row: &'a mut Hip3State,
}

impl MigrationRow<'_> {
    pub fn state(&self) -> &Hip3State {
        self.row
    }

    pub fn last_settlement_time_mut(&mut self) -> &mut Timestamp {
        &mut self.row.last_settlement_time
    }

    pub fn deploy_time_mut(&mut self) -> &mut Timestamp {
        &mut self.row.deploy_time
    }

    pub fn n_reserve_deployments_used_mut(&mut self) -> &mut u64 {
        &mut self.row.n_reserve_deployments_used
    }
}

impl Hip3State {
    /// Stage disabled-state M while running the selected migration body.
    /// A normal error restores only the saved disabled-state byte. The
    /// callback represents downstream work on the stable row through a
    /// view that protects the migration controls.
    /// Native panic / unwind and registry replacement are outside this path.
    pub fn run_quote_token_migration<T, E>(
        &mut self,
        operation: impl FnOnce(MigrationRow<'_>) -> Result<T, E>,
    ) -> Result<T, MigrationError<E>> {
        let saved = std::mem::replace(&mut self.disabled_state, DisabledState::M);
        let result = if self.m {
            Err(MigrationError::Marked)
        } else {
            operation(MigrationRow { row: self }).map_err(MigrationError::Operation)
        };
        if result.is_err() {
            self.disabled_state = saved;
        }
        result
    }


    /// Encodes `state` by delegating to the validated `node115-hip3-disabled-record` encoder.
    pub fn encode_msgpack(&self, mode: WireMode, out: &mut Vec<u8>) {
        let rec = StateRecord {
            last_settlement_time: self.last_settlement_time,
            deploy_time: self.deploy_time,
            n_reserve_deployments_used: self.n_reserve_deployments_used,
            disabled_state: to_record_disabled_state(self.disabled_state),
            m: self.m,
        };
        let encoded = encode_state_record(rec, mode.record_mode());
        out.extend_from_slice(encoded.as_bytes());
    }
}

/// Per-DEX metadata envelope (`0x2bc2700` `Main` vs `Hip3`).
///
/// The optional trailing HIP-3 fields (`hip3_backstop_liquidator_state`, `ss`,
/// `df`) are represented as raw opaque MessagePack byte slices until their
/// inner payload layouts are individually closed. The four `Main` fields are
/// typed after `research/work-items/RE-007-node115-main-oi-state-fields`.
#[derive(Clone, Debug)]
pub enum DexMetadata {
    Main {
        /// `(asset, recent OI)` entries in the order the native container
        /// yields them (ring-buffer order, or ascending keys in its B-tree
        /// form); written as an array of `[uint, int]` pairs.
        asset_to_recent_oi: Vec<(u64, i64)>,
        /// `(asset, max OI per second)` entries in container order; written as
        /// an array of `[uint, uint]` pairs by the `asset_to_oi_cap` loop.
        override_max_oi_per_second: Vec<(u64, u64)>,
        reset_recent_oi_bucket_guard: RecentOiBucketGuard,
        /// A B-tree set of 8-byte keys, written as an array of unsigned
        /// integers in ascending order.
        assets_at_open_interest_cap: BTreeSet<u64>,
    },
    Hip3 {
        limits: Hip3Limits,
        schema: Box<Hip3Schema>,
        state: Hip3State,
        backstop_liquidator_state: Option<Vec<u8>>,
        ss: Option<Vec<u8>>,
        df: Option<Vec<u8>>,
    },
}

impl DexMetadata {
    pub const fn kind(&self) -> DexKind {
        match self {
            Self::Main { .. } => DexKind::Main,
            Self::Hip3 { .. } => DexKind::Hip3,
        }
    }

    /// Computes the exact dynamic HIP-3 field count (`3..=6`) observed at `0x2bc2700`.
    pub fn hip3_field_count(&self) -> Option<usize> {
        match self {
            Self::Main { .. } => None,
            Self::Hip3 {
                backstop_liquidator_state,
                ss,
                df,
                ..
            } => Some(
                3 + usize::from(backstop_liquidator_state.is_some())
                    + usize::from(ss.is_some())
                    + usize::from(df.is_some()),
            ),
        }
    }

    /// The `setSubDeployers` apply step on one row, as #115 `0x448cad0`
    /// (raw 11 body, through GOT `0x64e7c68`): Main fails, and a HIP-3 row
    /// takes the table [`SubDeployers::apply_changes`] builds from its
    /// deployer, or keeps its table on a rejection
    /// (RE-010-node115-sub-deployer-table-insert).
    pub fn set_sub_deployers(
        &mut self,
        changes: &[SubDeployerChange],
    ) -> Result<(), SetSubDeployersError> {
        match self {
            Self::Main { .. } => Err(SetSubDeployersError::MainDex),
            Self::Hip3 { schema, .. } => {
                schema.sub_deployers = schema
                    .sub_deployers
                    .apply_changes(&schema.deployer, changes)?;
                Ok(())
            }
        }
    }

    /// Encodes the `{"Main": ...}` or `{"Hip3": ...}` envelope matching `0x2bc2700`.
    pub fn encode_msgpack(&self, mode: WireMode, out: &mut Vec<u8>) {
        let map = mode.is_map();
        out.push(0x81); // fixmap(1)
        msgpack::write_str(out, self.kind().wire_name().as_bytes());

        match self {
            Self::Main {
                asset_to_recent_oi,
                override_max_oi_per_second,
                reset_recent_oi_bucket_guard,
                assets_at_open_interest_cap,
            } => {
                out.push(if map { 0x84 } else { 0x94 });
                if map {
                    msgpack::write_str(out, b"asset_to_recent_oi");
                }
                encode_uint_int_pairs(asset_to_recent_oi, out);
                if map {
                    msgpack::write_str(out, b"override_max_oi_per_second");
                }
                encode_uint_pairs(override_max_oi_per_second.iter().copied(), out);
                if map {
                    msgpack::write_str(out, b"reset_recent_oi_bucket_guard");
                }
                reset_recent_oi_bucket_guard.encode_msgpack(mode, out);
                if map {
                    msgpack::write_str(out, b"assets_at_open_interest_cap");
                }
                // `0x2246990`: array header with the set length, then one
                // unsigned integer per key in B-tree (ascending) order.
                msgpack::write_array_len(out, assets_at_open_interest_cap.len());
                for &asset in assets_at_open_interest_cap {
                    msgpack::write_u64(out, asset);
                }
            }
            Self::Hip3 {
                limits,
                schema,
                state,
                backstop_liquidator_state,
                ss,
                df,
            } => {
                let count = self.hip3_field_count().unwrap_or(3);
                if map {
                    msgpack::write_map_len(out, count);
                } else {
                    msgpack::write_array_len(out, count);
                }
                if map {
                    msgpack::write_str(out, b"limits");
                }
                limits.encode_msgpack(mode, out);
                if map {
                    msgpack::write_str(out, b"schema");
                }
                schema.encode_msgpack(mode, out);
                if map {
                    msgpack::write_str(out, b"state");
                }
                state.encode_msgpack(mode, out);
                if let Some(raw) = backstop_liquidator_state {
                    if map {
                        msgpack::write_str(out, b"hip3_backstop_liquidator_state");
                    }
                    out.extend_from_slice(raw);
                }
                if let Some(raw) = ss {
                    if map {
                        msgpack::write_str(out, b"ss");
                    }
                    out.extend_from_slice(raw);
                }
                if let Some(raw) = df {
                    if map {
                        msgpack::write_str(out, b"df");
                    }
                    out.extend_from_slice(raw);
                }
            }
        }
    }
}
