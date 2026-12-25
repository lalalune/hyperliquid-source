#![forbid(unsafe_code)]
//! RE-009 / #3923. Compact ABCI exchange writer, node 115.
//! The callbacks are the boundary of the reconstruction. They receive
//! header counts, wire keys, and either typed values or opaque field spans.
//! The public API never reinterprets bytes as a Rust object.

#![allow(non_snake_case)]
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::io;

#[derive(Debug)]
pub enum ValueWriteError {
    Marker(io::Error),
    Data(io::Error),
}

#[derive(Debug)]
pub enum Error {
    Write(ValueWriteError),
    UnknownLength,
    InvalidDataModel(&'static str),
    DepthLimitExceeded,
    Syntax(String),
}

pub enum Marker {
    FixMap(u8),
    FixArray(u8),
    Map16,
    Array16,
    Map32,
    Array32,
}

impl From<ValueWriteError> for Error {
    #[inline]
    fn from(e: ValueWriteError) -> Self {
        Self::Write(e)
    }
}

pub type Done = Result<(), Error>;

#[repr(transparent)]
pub struct Storage<const N: usize>(pub [u8; N]);
impl<const N: usize> Default for Storage<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

// The iterator establishes stride N. TAG distinguishes the six uses.
// An opaque row stands in for a key/value pair. The test tree orders
// complete rows lexicographically. Native keys and their order remain open.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub struct Row<const N: usize, const T: usize>(pub [u8; N]);

pub enum Map<const N: usize, const TAG: usize> {
    Ring(VecDeque<(Row<N, TAG>, ())>),
    Tree(BTreeMap<Row<N, TAG>, ()>),
}
impl<const N: usize, const TAG: usize> Default for Map<N, TAG> {
    fn default() -> Self {
        Self::Ring(VecDeque::new())
    }
}
pub enum Rows<'a, const N: usize, const TAG: usize> {
    Ring(vec_deque::Iter<'a, (Row<N, TAG>, ())>),
    Tree(btree_map::Iter<'a, Row<N, TAG>, ()>),
}
pub struct Wrapped<'a, const N: usize, const TAG: usize>(Rows<'a, N, TAG>);
impl<'a, const N: usize, const TAG: usize> Iterator for Rows<'a, N, TAG> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(d) => d.next().map(|(k, _)| &k.0[..]),
            Self::Tree(b) => b.next().map(|(k, _)| &k.0[..]),
        }
    }
}
impl<const N: usize, const TAG: usize> Map<N, TAG> {
    #[inline(always)]
    fn rows(&self) -> Rows<'_, N, TAG> {
        match self {
            Self::Ring(r) => Rows::Ring(r.iter()),
            Self::Tree(t) => Rows::Tree(t.iter()),
        }
    }
}

// The compact serializer places the nested structs in one allocation.
// Names with a scope prefix disambiguate fields with the same wire key.
// Storage spans end at the next observed member and may include padding.
#[repr(C)]
#[derive(Default)]
pub struct Exchange {
    pub ctx: Storage<0x80>,
    pub native_token: Option<u64>,
    pub spot_infos: Storage<0x18>,
    pub token_infos: Storage<0x18>,
    pub canonical_tokens2: Storage<0x18>,
    pub outr: Storage<0x1d8>,
    pub dtl: Storage<0x48>,
    pub token_id_to_token: Map<24, 0>,
    pub token_to_approx_usdc_pxs: Storage<0x20>,
    pub token_name_to_canonical_deployer: Storage<0x20>,
    pub token_to_first_time_enabled_as_quote: Storage<0x20>,
    pub quote_token_to_status: Storage<0x20>,
    pub ta2: Storage<0x20>,
    pub liquid_base_tokens: Storage<0x18>,
    pub liquid_quote_tokens: Storage<0x18>,
    pub allow_duplicate_token_names: bool,
    pub _pad1: Storage<7>,
    pub user_states: Storage<0x48>,
    pub soh: Storage<0x118>,
    pub daily_exchange_scaled_and_raw_vlms: Map<24, 1>,
    pub token_to_genesis: Map<96, 2>,
    pub token_to_max_supply: Map<16, 3>,
    pub token_fees_collected: Storage<0x20>,
    pub evm_transfer_escrows: Storage<0x20>,
    pub token_to_pending_evm_contract: Storage<0x20>,
    pub pmr: Storage<0x20>,
    pub eec: Storage<0x18>,
    pub spot_dusting_opted_out_users: Storage<0x18>,
    pub eebl: Storage<0x10>,
    pub blp: Storage<0x150>,
    pub cls: Storage<0x18>,
    pub fee_schedule: Storage<0xb0>,
    pub fee_user_states: Storage<0x48>,
    pub referrer_states: Map<104, 4>,
    pub code_to_referrer: Map<48, 5>,
    pub collected_builder_fees: Storage<0x20>,
    pub unrewarded_users: Storage<0x18>,
    pub referral_bucket_millis: u64,
    pub total_fees_collected: u64,
    pub total_spot_fees_collected: u64,
    pub trials_disabled: bool,
    pub _pad2: Storage<7>,
    pub ust: Storage<0x48>,
    pub uac: Storage<0x48>,
    pub uaR: Storage<0x20>,
    pub vlt: Storage<0x20>,
    pub msc: Storage<0x40>,
    pub ctr: Storage<0x100>,
    pub qus: Storage<0x18>,
    pub pmu: u64,
    pub pdl: bool,
    pub hcm: u8,
    pub chn: u8,
    pub _pad3: Storage<5>,
    pub bridge2: Storage<0x1e8>,
    pub c_staking: Storage<0x360>,
    pub scheduled_freeze_height: Option<u64>,
    pub hlp_start_of_day_account_value: Option<u64>,
    pub hyper_evm: Storage<0xbb8>,
    pub partial_liquidation_cooldown: Option<f64>,
    pub validator_l1_stream_tracker: Storage<0x40>,
    pub hil: Storage<0x28>,
    pub pt: Storage<0xb0>,
    pub msc_exchange: Storage<0xf8>,
    pub register_token_gas_auction: Storage<0x40>,
    pub perp_deploy_gas_auction: Storage<0x40>,
    pub spot_pair_deploy_gas_auction: Storage<0x40>,
    pub perp_dexs: Storage<0x18>,
    pub spot_books: Storage<0x18>,
    pub user_to_main_agent: Storage<0x48>,
    pub user_to_extra_agents: Storage<0x48>,
    pub agent_to_user: Storage<0x48>,
    pub address_to_nonce_set: Storage<0x48>,
    pub user_to_pending_agent_removals: Storage<0x48>,
    pub sub_account_tracker: Storage<0x90>,
    pub spot_twap_tracker: Storage<0x58>,
    pub vtg: Storage<0x38>,
    pub oh: Storage<0x20>,
    pub lhvt: Storage<0xb8>,
    pub advt: Storage<0xb8>,
    pub staking: Storage<0x80>,
    pub user_to_display_name: Storage<0x20>,
    pub user_to_scheduled_cancel: Storage<0x20>,
    pub hyperliquidity: Storage<0x30>,
    pub user_to_evm_state: Storage<0x20>,
    pub multi_sig_tracker: Storage<0x20>,
    pub reserve_accumulators: Storage<0x20>,
    pub validator_l1_vote_tracker: Storage<0x48>,
    pub staking_link_tracker: Storage<0x20>,
    pub action_delayer: Storage<0x78>,
    pub user_to_evm_to_l1_wei_remaining: Storage<0x20>,
    pub funding_distribute_guard: Storage<0x10>,
    pub funding_update_guard: Storage<0x10>,
    pub cancel_aggressive_orders_at_open_interest_cap_guard: Storage<0x10>,
    pub book_empty_user_states_pruning_guard: Storage<0x10>,
    pub begin_block_logic_guard: Storage<0x10>,
    pub default_hip3_limits: Storage<0x30>,
    pub hip3_stale_mark_px_guard: Storage<0x10>,
    pub allowed_liquidators: Storage<0x18>,
    pub funding_err_dur_guard: Storage<0x20>,
    pub max_order_distance_from_anchor: f64,
    pub post_only_until_height: u64,
    pub prune_agent_idx: u64,
    pub max_hlp_withdraw_fraction_per_day: f64,
    pub pvs: Storage<0x10>,
    pub disabled_precompiles: Storage<0x18>,
    pub initial_usdc_evm_system_balance: u64,
    pub pmn: u64,
    pub _pad4: Storage<0x10>,
    pub last_hlp_cancel_time: Storage<12>,
    pub post_only_until_time: Storage<12>,
    pub lvt: Storage<12>,
    pub spot_disabled: bool,
    pub evm_enabled: bool,
    pub hip3_no_cross: bool,
    pub dex_abstraction_enabled: bool,
    pub pmi: Storage<0x18>,
}

#[repr(C)]
pub struct State {
    pub exchange: Box<Exchange>,
}

pub enum Value<'a, 'b> {
    Word(u64),
    Float(f64),
    Optional(Option<u64>),
    OptionalFloat(Option<f64>),
    Bool(bool),
    Switch(u8),
    Newtype(&'static str, &'a [u8]),
    Record(&'a [u8]),
    Rows(usize, &'a mut dyn Iterator<Item = &'b [u8]>),
}
/// The envelope and field order are recovered. Callbacks provide the
/// downstream codecs. A callback can return a real I/O or data error.
pub trait Backend {
    fn map(&mut self, n: u32) -> Result<Marker, ValueWriteError>;
    fn array(&mut self, n: u32) -> Result<Marker, ValueWriteError>;
    fn key(&mut self, k: &str) -> Result<(), ValueWriteError>;
    fn field(&mut self, name: &str, v: Value<'_, '_>) -> Done;
}
pub struct Output {
    pub backend: Box<dyn Backend>,
}
#[repr(C)]
pub struct Serializer<'b> {
    pub output: &'b mut Output,
    pub depth: u16,
    pub human_readable: bool,
    pub named: bool,
    pub bytes: u8,
}
impl Serializer<'_> {
    #[inline(always)]
    fn backend(&mut self) -> &mut dyn Backend {
        // Keep the full serializer reference at the opaque call boundary.
        // Otherwise rustc passes just the backend in this isolated build.
        std::hint::black_box(&mut *self).output.backend.as_mut()
    }
}
struct Compound<'a, 'b> {
    se: &'a mut Serializer<'b>,
}

#[inline(never)]
fn write_map_len(se: &mut Serializer<'_>, n: u32) -> Result<Marker, ValueWriteError> {
    se.backend().map(n)
}
#[inline(never)]
fn write_array_len(se: &mut Serializer<'_>, n: u32) -> Result<Marker, ValueWriteError> {
    se.backend().array(n)
}
#[inline(never)]
fn write_str(se: &mut Serializer<'_>, key: &str) -> Result<(), ValueWriteError> {
    se.backend().key(key)
}
// The shared start helper accepts a name even though only the count
// and serializer mode influence the header it emits.
#[inline(never)]
fn start<'a, 'b>(
    se: &'a mut Serializer<'b>,
    tag: &str,
    n: usize,
) -> Result<Compound<'a, 'b>, Error> {
    std::hint::black_box(tag);
    Compound::begin(se, n as u32)
}
impl<'a, 'b> Compound<'a, 'b> {
    #[inline(always)]
    fn begin(se: &'a mut Serializer<'b>, n: u32) -> Result<Self, Error> {
        if se.named {
            write_map_len(se, n)?;
        } else {
            write_array_len(se, n)?;
        }
        Ok(Self { se })
    }
    // The two equivalent guards recover the observed cmp 1 and cmp 0 paths.
    #[inline(always)]
    fn key(&mut self, s: &str) -> Done {
        if !self.se.named {
            return Ok(());
        }
        write_str(self.se, s)?;
        Ok(())
    }
    #[inline(always)]
    fn key_nested(&mut self, s: &str) -> Done {
        if self.se.named {
            write_str(self.se, s)?;
        }
        Ok(())
    }
    #[inline(always)]
    fn nested(
        &mut self,
        key: &str,
        v: &Exchange,
        f: impl FnOnce(&Exchange, &mut Serializer<'_>) -> Done,
    ) -> Done {
        self.key_nested(key)?;
        f(v, self.se)
    }
    #[inline(always)]
    fn map<const N: usize, const T: usize>(&mut self, s: &str, m: &Map<N, T>) -> Done {
        self.key_nested(s)?;
        serialize_map(m, self.se)
    }
}
#[inline(never)]
fn collect<const N: usize, const T: usize>(
    se: &mut Serializer<'_>,
    Wrapped(mut it): Wrapped<'_, N, T>,
) -> Done {
    se.backend().field("", Value::Rows(T, &mut it))
}
// Each family describes a distinct out-of-line call signature. The
// fixed-key form owns its key. Record-only calls follow a separate key.
macro_rules! fixed {
    ($name:ident,$n:expr,$key:literal) => {
        #[inline(never)]
        fn $name(se: &mut Serializer<'_>, v: &Storage<$n>) -> Done {
            if se.named {
                write_str(se, $key)?;
            }
            se.backend().field($key, Value::Record(&v.0))
        }
    };
    ($name:ident,$n:expr) => {
        #[inline(never)]
        fn $name(se: &mut Serializer<'_>, v: &Storage<$n>) -> Done {
            se.backend().field(stringify!($name), Value::Record(&v.0))
        }
    };
}
macro_rules! reversed {
    ($name:ident,$n:expr) => {
        #[inline(never)]
        fn $name(v: &Storage<$n>, se: &mut Serializer<'_>) -> Done {
            se.backend().field(stringify!($name), Value::Record(&v.0))
        }
    };
}
macro_rules! keyed {
    ($name:ident,$n:expr) => {
        #[inline(never)]
        fn $name(se: &mut Serializer<'_>, key: &str, v: &Storage<$n>) -> Done {
            if se.named {
                write_str(se, key)?;
            }
            se.backend().field(key, Value::Record(&v.0))
        }
    };
    ($name:ident,$n:expr,newtype) => {
        #[inline(never)]
        fn $name(se: &mut Serializer<'_>, tag: &str, v: &Storage<$n>) -> Done {
            se.backend()
                .field(tag, Value::Newtype(stringify!($name), &v.0))
        }
    };
}
macro_rules! scalar {
    ($name:ident,$v:ty,$variant:ident) => {
        #[inline(never)]
        fn $name(se: &mut Serializer<'_>, key: &str, v: $v) -> Done {
            if se.named {
                write_str(se, key)?;
            }
            se.backend().field(key, Value::$variant(v))
        }
    };
    ($name:ident,$v:ty,$variant:ident,$key:literal) => {
        #[inline(never)]
        fn $name(se: &mut Serializer<'_>, v: $v) -> Done {
            if se.named {
                write_str(se, $key)?;
            }
            se.backend().field($key, Value::$variant(v))
        }
    };
}
reversed!(ctx, 0x80);
keyed!(clearinghouses, 24, newtype);
fixed!(spot_infos, 24);
keyed!(tokens, 24, newtype);
fixed!(canonical_tokens2, 24);
#[inline(never)]
fn flag(se: &mut Serializer<'_>, v: bool) -> Done {
    se.backend().field("", Value::Bool(v))
}
fixed!(approx, 32, "token_to_approx_usdc_pxs");
keyed!(liquid, 24);
fixed!(canonical_deployer, 32, "token_name_to_canonical_deployer");
fixed!(first_quote, 32, "token_to_first_time_enabled_as_quote");
fixed!(quote_status, 32, "quote_token_to_status");
fixed!(outr, 0x1d8, "outr");
fixed!(ta2, 32, "ta2");
fixed!(dtl, 0x48, "dtl");
fixed!(user_states, 0x48);
fixed!(token_fees, 32, "token_fees_collected");
scalar!(native_token, Option<u64>, Optional, "native_token");
keyed!(list, 24);
fixed!(escrows, 32, "evm_transfer_escrows");
keyed!(eec, 24);
fixed!(eebl, 16, "eebl");
fixed!(pending, 32, "token_to_pending_evm_contract");
fixed!(pmr, 32, "pmr");
fixed!(soh, 0x118, "soh");
reversed!(fee_schedule, 0xb0);
fixed!(unrewarded, 24);
fixed!(fee_user_states, 0x48);
// Both callers pass a 22-byte key. rustc specializes the length.
#[inline(never)]
fn word22(se: &mut Serializer<'_>, key: &str, v: u64) -> Done {
    if se.named {
        write_str(se, key)?;
    }
    se.backend().field(key, Value::Word(v))
}
scalar!(fees, u64, Word, "total_fees_collected");
scalar!(spot_fees, u64, Word, "total_spot_fees_collected");
fixed!(builder_fees, 32, "collected_builder_fees");
scalar!(boolean, bool, Bool);
fixed!(ust, 0x48);
scalar!(chain, u8, Switch, "chn");
fixed!(uaR, 32, "uaR");
fixed!(blp, 0x150, "blp");
fixed!(ctr, 0x100, "ctr");
fixed!(uac, 0x48, "uac");
fixed!(vlt, 32, "vlt");
scalar!(hcm, u8, Switch, "hcm");
scalar!(word, u64, Word);
fixed!(locus_msc, 0x40, "msc");
#[inline(never)]
fn aux(se: &mut Serializer<'_>) -> Done {
    if se.named {
        write_str(se, "aux")?;
    }
    // The no-auxiliary-state variant serializes as an empty sequence.
    write_array_len(se, 0)?;
    Ok(())
}
keyed!(perp_dexs, 24, newtype);
keyed!(books, 24, newtype);
fixed!(main_agent, 0x48);
fixed!(extra_agents, 0x48);
fixed!(agent_user, 0x48);
fixed!(nonces, 0x48);
fixed!(removals, 0x48);
reversed!(guard, 16);
keyed!(guard_field, 16);
fixed!(sub_account, 0x90, "sub_account_tracker");
fixed!(bridge2, 0x1e8, "bridge2");
fixed!(staking, 0x80, "staking");
fixed!(c_staking, 0x360, "c_staking");
fixed!(funding_err, 0x20, "funding_err_dur_guard");
scalar!(float, f64, Float);
scalar!(freeze, Option<u64>, Optional, "scheduled_freeze_height");
keyed!(time, 12);
fixed!(spot_twap, 0x58, "spot_twap_tracker");
fixed!(display_name, 32, "user_to_display_name");
fixed!(cancel, 32, "user_to_scheduled_cancel");
fixed!(hyperliquidity, 0x30, "hyperliquidity");
scalar!(opt_word, Option<u64>, Optional);
fixed!(pvs, 16, "pvs");
keyed!(auction, 0x40);
fixed!(evm, 0xbb8, "hyper_evm");
fixed!(vtg, 0x38, "vtg");
fixed!(evm_state, 32, "user_to_evm_state");
fixed!(multi_sig, 32, "multi_sig_tracker");
fixed!(reserves, 32, "reserve_accumulators");
scalar!(opt_float, Option<f64>, OptionalFloat);
fixed!(l1_vote, 0x48, "validator_l1_vote_tracker");
fixed!(staking_link, 32, "staking_link_tracker");
fixed!(delayer, 0x78, "action_delayer");
fixed!(limits, 0x30, "default_hip3_limits");
fixed!(disabled, 24, "disabled_precompiles");
scalar!(balance, u64, Word);
fixed!(stream, 0x40, "validator_l1_stream_tracker");
fixed!(remaining, 32, "user_to_evm_to_l1_wei_remaining");
fixed!(hil, 0x28, "hil");
fixed!(oh, 32, "oh");
fixed!(pt, 0xb0, "pt");
fixed!(pmi, 24, "pmi");
fixed!(lhvt, 0xb8, "lhvt");
fixed!(advt, 0xb8, "advt");
fixed!(msc, 0xf8, "msc");

// Keep genuinely dynamic key and tag parameters in this standalone
// crate, including when the parent has only one use of a helper.
pub enum Dynamic<'a> {
    Clearinghouses(&'a Storage<24>),
    Tokens(&'a Storage<24>),
    PerpDexs(&'a Storage<24>),
    Books(&'a Storage<24>),
    Eec(&'a Storage<24>),
    Optional(Option<u64>),
    OptionalFloat(Option<f64>),
    Balance(u64),
}
pub fn keyed(se: &mut Serializer<'_>, key: &str, v: Dynamic<'_>) -> Done {
    match v {
        Dynamic::Clearinghouses(x) => clearinghouses(se, key, x),
        Dynamic::Tokens(x) => tokens(se, key, x),
        Dynamic::PerpDexs(x) => perp_dexs(se, key, x),
        Dynamic::Books(x) => books(se, key, x),
        Dynamic::Eec(x) => eec(se, key, x),
        Dynamic::Optional(x) => opt_word(se, key, x),
        Dynamic::OptionalFloat(x) => opt_float(se, key, x),
        Dynamic::Balance(x) => balance(se, key, x),
    }
}

// Treat the key and value as one fallible operation. Do not evaluate
// the value expression if writing the key failed.
macro_rules! field {
    ($st:ident, $key:literal, $write:expr) => {
        match $st.key($key) {
            Ok(()) => $write,
            Err(e) => Err(e),
        }
    };
}

#[inline(always)]
fn meta(s: &Exchange, mut st: Compound<'_, '_>) -> Done {
    field!(st, "spot_infos", spot_infos(st.se, &s.spot_infos))?;
    field!(
        st,
        "token_infos",
        tokens(st.se, "TokenInfos", &s.token_infos)
    )?;
    st.map("token_id_to_token", &s.token_id_to_token)?;
    field!(
        st,
        "canonical_tokens2",
        canonical_tokens2(st.se, &s.canonical_tokens2)
    )?;
    let v = s.allow_duplicate_token_names;
    field!(st, "allow_duplicate_token_names", flag(st.se, v))?;
    approx(st.se, &s.token_to_approx_usdc_pxs)?;
    liquid(st.se, "liquid_base_tokens", &s.liquid_base_tokens)?;
    canonical_deployer(st.se, &s.token_name_to_canonical_deployer)?;
    first_quote(st.se, &s.token_to_first_time_enabled_as_quote)?;
    liquid(st.se, "liquid_quote_tokens", &s.liquid_quote_tokens)?;
    quote_status(st.se, &s.quote_token_to_status)?;
    outr(st.se, &s.outr)?;
    ta2(st.se, &s.ta2)?;
    dtl(st.se, &s.dtl)?;
    Ok(())
}

#[inline(always)]
fn spot(s: &Exchange, mut st: Compound<'_, '_>) -> Done {
    st.key_nested("meta")?;
    let sub = start(st.se, "SpotMeta", 14)?;
    meta(s, sub)?;
    field!(st, "user_states", user_states(st.se, &s.user_states))?;
    st.map(
        "daily_exchange_scaled_and_raw_vlms",
        &s.daily_exchange_scaled_and_raw_vlms,
    )?;
    st.map("token_to_genesis", &s.token_to_genesis)?;
    st.map("token_to_max_supply", &s.token_to_max_supply)?;
    token_fees(st.se, &s.token_fees_collected)?;
    native_token(st.se, s.native_token)?;
    list(
        st.se,
        "spot_dusting_opted_out_users",
        &s.spot_dusting_opted_out_users,
    )?;
    escrows(st.se, &s.evm_transfer_escrows)?;
    eec(st.se, "eec", &s.eec)?;
    eebl(st.se, &s.eebl)?;
    pending(st.se, &s.token_to_pending_evm_contract)?;
    pmr(st.se, &s.pmr)?;
    soh(st.se, &s.soh)?;
    Ok(())
}

#[inline(always)]
fn fee_tracker(s: &Exchange, mut st: Compound<'_, '_>) -> Done {
    field!(st, "fee_schedule", fee_schedule(&s.fee_schedule, st.se))?;
    field!(
        st,
        "unrewarded_users",
        unrewarded(st.se, &s.unrewarded_users)
    )?;
    field!(
        st,
        "user_states",
        fee_user_states(st.se, &s.fee_user_states)
    )?;
    st.map("referrer_states", &s.referrer_states)?;
    st.map("code_to_referrer", &s.code_to_referrer)?;
    word22(st.se, "referral_bucket_millis", s.referral_bucket_millis)?;
    fees(st.se, s.total_fees_collected)?;
    spot_fees(st.se, s.total_spot_fees_collected)?;
    builder_fees(st.se, &s.collected_builder_fees)?;
    boolean(st.se, "trials_disabled", s.trials_disabled)?;
    Ok(())
}

#[inline(always)]
fn locus(s: &Exchange, se: &mut Serializer<'_>) -> Done {
    let mut st = Compound::begin(se, 17)?;
    field!(st, "ctx", ctx(&s.ctx, st.se))?;
    field!(st, "cls", clearinghouses(st.se, "Clearinghouses", &s.cls))?;
    st.key_nested("scl")?;
    let sub = start(st.se, "SpotClearinghouse", 14)?;
    spot(s, sub)?;
    st.key_nested("ftr")?;
    let sub = start(st.se, "FeeTracker", 10)?;
    fee_tracker(s, sub)?;
    field!(st, "ust", ust(st.se, &s.ust))?;
    chain(st.se, s.chn)?;
    boolean(st.se, "pdl", s.pdl)?;
    uaR(st.se, &s.uaR)?;
    blp(st.se, &s.blp)?;
    list(st.se, "qus", &s.qus)?;
    ctr(st.se, &s.ctr)?;
    uac(st.se, &s.uac)?;
    vlt(st.se, &s.vlt)?;
    hcm(st.se, s.hcm)?;
    word(st.se, "pmu", s.pmu)?;
    locus_msc(st.se, &s.msc)?;
    aux(st.se)?;
    Ok(())
}

#[inline(always)]
fn agents(s: &Exchange, mut st: Compound<'_, '_>) -> Done {
    field!(
        st,
        "user_to_main_agent",
        main_agent(st.se, &s.user_to_main_agent)
    )?;
    field!(
        st,
        "user_to_extra_agents",
        extra_agents(st.se, &s.user_to_extra_agents)
    )?;
    field!(st, "agent_to_user", agent_user(st.se, &s.agent_to_user))?;
    field!(
        st,
        "address_to_nonce_set",
        nonces(st.se, &s.address_to_nonce_set)
    )?;
    field!(
        st,
        "user_to_pending_agent_removals",
        removals(st.se, &s.user_to_pending_agent_removals)
    )?;
    Ok(())
}

#[inline(always)]
fn exchange(s: &Exchange, se: &mut Serializer<'_>) -> Done {
    let mut st = Compound::begin(se, 59)?;
    st.key_nested("locus")?;
    locus(s, st.se)?;
    field!(st, "perp_dexs", perp_dexs(st.se, "PerpDexs", &s.perp_dexs))?;
    field!(st, "spot_books", books(st.se, "Books", &s.spot_books))?;
    st.key_nested("agent_tracker")?;
    let sub = start(st.se, "AgentTracker", 5)?;
    agents(s, sub)?;
    field!(
        st,
        "funding_distribute_guard",
        guard(&s.funding_distribute_guard, st.se)
    )?;
    guard_field(st.se, "funding_update_guard", &s.funding_update_guard)?;
    sub_account(st.se, &s.sub_account_tracker)?;
    list(st.se, "allowed_liquidators", &s.allowed_liquidators)?;
    bridge2(st.se, &s.bridge2)?;
    staking(st.se, &s.staking)?;
    c_staking(st.se, &s.c_staking)?;
    funding_err(st.se, &s.funding_err_dur_guard)?;
    float(
        st.se,
        "max_order_distance_from_anchor",
        s.max_order_distance_from_anchor,
    )?;
    freeze(st.se, s.scheduled_freeze_height)?;
    guard_field(
        st.se,
        "cancel_aggressive_orders_at_open_interest_cap_guard",
        &s.cancel_aggressive_orders_at_open_interest_cap_guard,
    )?;
    time(st.se, "last_hlp_cancel_time", &s.last_hlp_cancel_time)?;
    time(st.se, "post_only_until_time", &s.post_only_until_time)?;
    word22(st.se, "post_only_until_height", s.post_only_until_height)?;
    spot_twap(st.se, &s.spot_twap_tracker)?;
    display_name(st.se, &s.user_to_display_name)?;
    guard_field(
        st.se,
        "book_empty_user_states_pruning_guard",
        &s.book_empty_user_states_pruning_guard,
    )?;
    cancel(st.se, &s.user_to_scheduled_cancel)?;
    hyperliquidity(st.se, &s.hyperliquidity)?;
    boolean(st.se, "spot_disabled", s.spot_disabled)?;
    word(st.se, "prune_agent_idx", s.prune_agent_idx)?;
    float(
        st.se,
        "max_hlp_withdraw_fraction_per_day",
        s.max_hlp_withdraw_fraction_per_day,
    )?;
    opt_word(
        st.se,
        "hlp_start_of_day_account_value",
        s.hlp_start_of_day_account_value,
    )?;
    pvs(st.se, &s.pvs)?;
    auction(
        st.se,
        "register_token_gas_auction",
        &s.register_token_gas_auction,
    )?;
    auction(st.se, "perp_deploy_gas_auction", &s.perp_deploy_gas_auction)?;
    auction(
        st.se,
        "spot_pair_deploy_gas_auction",
        &s.spot_pair_deploy_gas_auction,
    )?;
    evm(st.se, &s.hyper_evm)?;
    vtg(st.se, &s.vtg)?;
    guard_field(st.se, "begin_block_logic_guard", &s.begin_block_logic_guard)?;
    evm_state(st.se, &s.user_to_evm_state)?;
    multi_sig(st.se, &s.multi_sig_tracker)?;
    reserves(st.se, &s.reserve_accumulators)?;
    opt_float(
        st.se,
        "partial_liquidation_cooldown",
        s.partial_liquidation_cooldown,
    )?;
    boolean(st.se, "evm_enabled", s.evm_enabled)?;
    l1_vote(st.se, &s.validator_l1_vote_tracker)?;
    staking_link(st.se, &s.staking_link_tracker)?;
    delayer(st.se, &s.action_delayer)?;
    limits(st.se, &s.default_hip3_limits)?;
    guard_field(
        st.se,
        "hip3_stale_mark_px_guard",
        &s.hip3_stale_mark_px_guard,
    )?;
    disabled(st.se, &s.disabled_precompiles)?;
    time(st.se, "lvt", &s.lvt)?;
    boolean(st.se, "hip3_no_cross", s.hip3_no_cross)?;
    balance(
        st.se,
        "initial_usdc_evm_system_balance",
        s.initial_usdc_evm_system_balance,
    )?;
    stream(st.se, &s.validator_l1_stream_tracker)?;
    remaining(st.se, &s.user_to_evm_to_l1_wei_remaining)?;
    boolean(st.se, "dex_abstraction_enabled", s.dex_abstraction_enabled)?;
    hil(st.se, &s.hil)?;
    oh(st.se, &s.oh)?;
    pt(st.se, &s.pt)?;
    pmi(st.se, &s.pmi)?;
    word(st.se, "pmn", s.pmn)?;
    lhvt(st.se, &s.lhvt)?;
    advt(st.se, &s.advt)?;
    msc(st.se, &s.msc_exchange)?;
    Ok(())
}

#[inline(never)]
pub fn write_state(state: &State, se: &mut Serializer<'_>) -> Done {
    let mut st = Compound::begin(se, 1)?;
    let s = &*state.exchange;
    st.nested("exchange", s, exchange)?;
    Ok(())
}

#[inline(always)]
fn serialize_map<const N: usize, const T: usize>(m: &Map<N, T>, se: &mut Serializer<'_>) -> Done {
    collect::<N, T>(se, Wrapped(m.rows()))
}

// Preserve the public iterator ABI, including the returned sret address.
// The two 24-byte instantiations are merged in this object.
pub type RingIter<const N: usize, const TAG: usize> =
    fn(&VecDeque<(Row<N, TAG>, ())>) -> vec_deque::Iter<'_, (Row<N, TAG>, ())>;
pub static TOKEN_IDS: RingIter<24, 0> = VecDeque::iter;
pub static DAILY_VOLUME: RingIter<24, 1> = VecDeque::iter;
pub static GENESIS: RingIter<96, 2> = VecDeque::iter;
pub static MAX_SUPPLY: RingIter<16, 3> = VecDeque::iter;
pub static REFERRERS: RingIter<104, 4> = VecDeque::iter;
pub static CODES: RingIter<48, 5> = VecDeque::iter;
