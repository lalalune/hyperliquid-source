//! Requests, replies and services used by the service body.
use crate::error::ActionError;
use std::fmt;
use std::future::Future;
use std::hint::black_box;
use std::panic::Location;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

pub type BoxFuture<'a, R> = Pin<Box<dyn Future<Output = R> + Send + 'a>>;
pub type Address = [u8; 20];

#[derive(Clone)]
pub struct UserKey {
    pub user: Address,
    pub flag: bool,
}
pub struct DexUser {
    pub user: Address,
    pub dex: String,
}
pub struct FlagUser {
    pub user: Address,
    pub flag: bool,
}
pub struct Builder {
    pub user: Address,
    pub builder: Address,
}

pub enum FileQuery {
    ReferrerStates,
    L4Snapshots { coin: Option<String>, users: bool, orders: bool },
}

pub enum InfoRequest {
    FileSnapshot { request: FileQuery, out_path: String, include_height: bool },
    WebData2 { user: UserKey },
    WebData3 { user: Address },
    Meta { dex: String },
    SpotMeta { debug: bool },
    OutcomeMeta,
    OutcomeDeployerLimits { dex: String },
    ClearinghouseState { dex: String, user: Address },
    SpotClearinghouseState { flag: bool, user: Address },
    OpenOrders { dex: String, user: Address },
    ExchangeStatus,
    FrontendOpenOrders { dex: String, user: Address },
    ActiveAssetData { dex: String, user: Address },
    MaxMarketOrderNtls,
    VaultSummaries { leader: Option<Address> },
    UserVaultEquities { user: Address },
    LeadingVaults { user: Address },
    ExtraAgents { user: Address },
    SubAccounts { dex: String, user: Address },
    SubAccounts2 { user: Address },
    UserFees { user: Address },
    UserRateLimit { user: Address },
    SpotDeployState { user: Address },
    SpotPairDeployAuctionStatus,
    PerpDeployAuctionStatus,
    Votes { user: Address },
    Delegations { user: Address },
    DelegatorSummary { user: Address },
    MaxBuilderFee { user: Address, builder: Address },
    UserToMultiSigSigners { user: Address },
    UserRole { user: Address },
    PerpsAtOpenInterestCap { dex: String },
    PerpDexLimits { dex: String },
    ValidatorL1Votes,
    MarginTable { dex: String, id: u32 },
    PerpDexs,
    AllPerpMetas,
    UserDexAbstraction { user: Address },
    PerpDexStatus { dex: String },
    BoleUserState { user: Address },
    BoleReserveState { token: u64 },
    AllBoleReserveStates,
    UserAbstraction { user: Address },
    PerpAnnotation { dex: String },
    PerpCategories,
    PerpConciseAnnotations,
    TokenAnnotation { token: u64 },
    TokenConciseAnnotations,
    SettledOutcome { id: u64, flag: bool },
    SettledQuestion { id: u64, flag: bool },
    ApprovedBuilders { user: Address },
    GossipPriorityAuctionStatus,
    OutcomeTemplates,
    Aqav2InterestHistory { token: u64 },
    UserStarState { user: Address },
}

pub struct W<const N: usize>(pub [u64; N]);
#[derive(Clone)]
pub struct R<const N: usize>(pub u64);
pub struct Opt<const N: usize>(pub Option<u64>, pub W<N>, pub String);
pub struct Opt2<const N: usize>(pub Option<Option<u64>>, pub W<N>);
pub struct Listed<const N: usize>(pub Vec<u64>, pub W<N>);
pub struct Status(pub Option<String>, pub u64);
pub struct Long<const N: usize>(pub Option<String>, pub W<N>);
pub struct Triple(pub Option<Option<String>>, pub u64);
pub struct QuestionBody {
    pub name: String,
    pub description: String,
    pub words: [u64; 2],
    pub outcomes: std::collections::BTreeMap<u64, u64>,
}
pub struct Question(pub Option<QuestionBody>);
#[derive(Clone, Copy)]
pub enum Five {
    A,
    B,
    C,
    D,
    E,
}
#[derive(Clone, Copy)]
pub enum Role {
    Missing,
    User,
    Vault,
    Agent(Address),
    SubAccount(Address),
}
#[derive(Clone)]
pub struct Summary {
    pub name: String,
    pub leader: Address,
    pub created: u64,
}
#[derive(Default)]
pub struct Detail {
    pub key: Option<u64>,
    pub name: String,
    pub title: String,
}
pub struct Combined {
    pub detail: Option<Detail>,
    pub profile: Profile,
    pub name: String,
    pub value: f64,
}
impl Combined {
    #[inline]
    pub fn new(body: Body, detail: Option<Detail>) -> Self {
        Combined { detail, profile: body.profile, name: body.name, value: body.value }
    }
}
#[derive(Default)]
pub struct Body {
    pub profile: Profile,
    pub name: String,
    pub value: f64,
}
#[derive(Default)]
pub struct Profile {
    pub a: String,
    pub b: String,
    pub c: String,
    pub d: String,
    pub e: String,
    pub note: Option<String>,
    pub words: [u64; 2],
}
#[derive(Clone, Copy)]
pub struct OutcomeQuery {
    pub id: u64,
    pub flag: bool,
}

pub enum InfoResponse {
    FileSnapshot,
    WebData2(Box<W<9>>),
    WebData3(Opt<8>),
    Meta(W<9>),
    AllPerpMetas(Vec<R<1>>),
    SpotMeta(Listed<3>),
    OutcomeMeta(Arc<W<3>>),
    OutcomeDeployerLimits(Vec<R<2>>),
    ClearinghouseState(W<15>),
    SpotClearinghouseState(Opt<16>),
    OpenOrders(Vec<R<3>>),
    ExchangeStatus(Status),
    FrontendOpenOrders(Vec<R<4>>),
    ActiveAssetData(W<13>),
    MaxMarketOrderNtls(Vec<R<5>>),
    VaultSummaries(Vec<Summary>),
    UserVaultEquities(Vec<R<6>>),
    LeadingVaults(Vec<R<7>>),
    ExtraAgents(Vec<R<8>>),
    SubAccounts(Vec<R<9>>),
    SubAccounts2(Vec<R<10>>),
    UserFees(Opt<31>),
    UserRateLimit { a: u64, b: u64, c: u64, d: u64 },
    SpotDeployState(Opt2<8>),
    SpotPairDeployAuctionStatus(Opt2<5>),
    PerpDeployAuctionStatus(Opt2<5>),
    Votes(Vec<R<11>>),
    Delegations(Vec<R<12>>),
    DelegatorSummary(W<4>),
    MaxBuilderFee(u64),
    UserToMultiSigSigners(Opt<0>),
    UserRole(Role),
    PerpsAtOpenInterestCap(Vec<R<13>>),
    ValidatorL1Votes(Vec<R<14>>),
    MarginTable(W<7>),
    PerpDexs(Vec<R<15>>),
    PerpDexLimits(W<7>),
    UserDexAbstraction(Option<bool>),
    PerpDexStatus(W<1>),
    BoleUserState(Opt<2>),
    BoleReserveState(W<13>),
    AllBoleReserveStates(Status),
    UserAbstraction(Five),
    PerpAnnotation(W<13>),
    PerpCategories(Status),
    PerpConciseAnnotations(Status),
    TokenAnnotation(Long<9>),
    TokenConciseAnnotations(Status),
    SettledOutcome(Option<Combined>),
    SettledQuestion(Question),
    ApprovedBuilders(Vec<R<16>>),
    GossipPriorityAuctionStatus(Long<3>),
    OutcomeTemplates(Vec<R<17>>),
    Aqav2InterestHistory(Triple),
    UserStarState(Status),
}

/// Handler failure; `Other` needs no destructor.
pub enum Failure {
    Action(ActionError),
    Other,
}
impl From<ActionError> for Failure {
    #[inline]
    fn from(error: ActionError) -> Self {
        Failure::Action(error)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Mainnet,
    Testnet,
    Sandbox,
    Local,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Auction {
    Perp,
    Spot,
    SpotPair,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    pub date: i32,
    pub second: u32,
    pub nanosecond: u32,
}
#[inline(never)]
pub fn now() -> Time {
    black_box(Time { date: 1, second: 2, nanosecond: 3 })
}

pub enum Label {
    Name(&'static str),
    Pair(u64, u64),
}
pub struct LockId {
    pub words: [u64; 4],
    pub enabled: bool,
}
#[track_caller]
pub fn track<R>(id: &LockId, run: impl FnOnce() -> R, worker_allowed: bool) -> R {
    if !id.enabled {
        return run();
    }
    let caller = Location::caller();
    let mut held = black_box(Vec::<(u64, u32, bool)>::new());
    for word in id.words {
        if held.iter().any(|row| row.0 == word) {
            held.push((word.rotate_left(7), caller.line(), worker_allowed));
        }
        held.push((word, caller.line(), worker_allowed));
    }
    black_box((&held, caller.file()));
    let result = run();
    held.clear();
    black_box(&held);
    result
}
#[repr(C)]
pub struct Lock<T> {
    stats: [u64; 38],
    id: LockId,
    more: [u64; 170],
    data: RwLock<T>,
}
impl<T> Lock<T> {
    pub fn new(data: T) -> Self {
        Lock {
            stats: [0; 38],
            id: LockId { words: [0; 4], enabled: black_box(true) },
            more: [0; 170],
            data: RwLock::new(data),
        }
    }
    #[inline]
    #[track_caller]
    pub fn read<R>(&self, label: &'static str, run: impl FnOnce(&T) -> R) -> R {
        let label = Label::Name(label);
        track(&self.id, || self.locked_read(run, &label), false)
    }
    #[inline]
    #[track_caller]
    pub fn write<R>(&self, label: &'static str, run: impl FnOnce(&mut T) -> R) -> R {
        let label = Label::Name(label);
        track(&self.id, || self.locked_write(run, &label), false)
    }
    #[inline(never)]
    fn locked_read<R>(&self, run: impl FnOnce(&T) -> R, label: &Label) -> R {
        black_box(label);
        run(&self.data.read().unwrap())
    }
    #[inline(never)]
    fn locked_write<R>(&self, run: impl FnOnce(&mut T) -> R, label: &Label) -> R {
        black_box(label);
        run(&mut self.data.write().unwrap())
    }
}
#[derive(Clone, Copy)]
pub struct Cached {
    pub count: u64,
    pub time: Time,
    pub role: Role,
}
#[repr(C)]
pub struct Caches {
    pub head: [u64; 441],
    pub outcome_meta: Lock<Arc<W<3>>>,
    pub small_vaults: Lock<Vec<Summary>>,
    pub roles: Lock<std::collections::BTreeMap<Address, Cached>>,
}
#[repr(C)]
pub struct Handler {
    pub state: Arc<Lock<u64>>,
    pub caches: Arc<Caches>,
}

/// The node compares this name the other way round (`<= 100`).
pub fn check_coin(name: String) -> Result<String, ActionError> {
    if name.len() <= 100 {
        Ok(name)
    } else {
        Err(ActionError::E344)
    }
}
pub fn check_name(name: String) -> Result<String, ActionError> {
    if name.len() > 100 {
        Err(ActionError::E344)
    } else {
        Ok(name)
    }
}

/// Text shown up to a fixed length.
pub struct Limited<T>(pub T);
impl<T: fmt::Display> fmt::Display for Limited<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write;
        struct Cut<'a, 'b> {
            out: &'a mut fmt::Formatter<'b>,
            left: usize,
        }
        impl Write for Cut<'_, '_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                self.left = self.left.saturating_sub(text.len());
                self.out.write_str(text)
            }
        }
        let mut cut = Cut { out: f, left: 10_000 };
        write!(cut, "{}", self.0)?;
        if cut.left == 0 {
            cut.out.write_str("[...]")?;
        }
        Ok(())
    }
}
/// Options of one log line.
#[derive(Default)]
pub struct LogOptions {
    pub target: Option<&'static str>,
    pub level: u32,
    pub kind: u16,
}
#[track_caller]
#[inline(never)]
pub fn log(options: &LogOptions, text: fmt::Arguments<'_>) {
    black_box((options.target.is_some(), options.level, options.kind, Location::caller()));
    black_box(text.to_string());
}
#[inline(never)]
pub fn max_market_order_ntls() -> Vec<R<5>> {
    black_box(Vec::new())
}

pub fn consume<T>(value: T) {
    drop(black_box(value));
}
