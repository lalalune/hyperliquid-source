//! Localhost HTTP/1.1 server for node #115 `/health`, `/info` (`info-api`),
//! and `/evm` EVM JSON-RPC (`evm-rpc`).

pub(crate) mod active_asset_data;
mod web_data;
mod block_overrides;
pub(crate) mod deployed_dexs;
#[cfg(test)]
mod archive_tests;
mod call_params;
mod evm_call;
mod evm_rpc_views;
mod gas_search;
mod fee_history;
#[cfg(test)]
mod evm_request_tests;
#[cfg(test)]
mod evm_state_tests;
#[cfg(test)]
mod read_params_tests;
#[cfg(test)]
mod fee_history_rpc_tests;
#[cfg(test)]
mod inventory_tests;
#[cfg(test)]
mod perp_dex_limits_tests;
#[cfg(test)]
mod perp_dexs_tests;
#[cfg(test)]
mod refusal_tests;
mod refused_writers;
mod rpc_params;
#[cfg(test)]
mod simulated_transaction_tests;
#[cfg(test)]
mod simulation_run_tests;
#[cfg(test)]
mod simulation_params_tests;
mod state_overrides;
mod state_params;
mod vote_replies;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use clearinghouse::margin_user_state::BUILTIN_MARGIN_TABLE_ID_LIMIT;
use evm_rpc::handlers::{OVERSIZED_RESPONSE_CODE, OVERSIZED_RESPONSE_MESSAGE};
use evm_rpc::request_admission::{Member, admit, refused_batch};
use evm_rpc::{
    EVM_RPC_CORE_METHODS, EVM_RPC_EXTRA_METHODS, EVM_RPC_MAX_BODY_BYTES,
    EVM_RPC_WRITE_FORWARD_METHOD, ExpensiveCallLimiter, FeeHistoryResult,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, LimiterSelector,
    MethodRouter, PermitOutcome, RATE_LIMITED_CODE, RATE_LIMITED_MESSAGE,
};
use global_constants::ChainName;
use info_api::handler::{
    PerpMetaEntry, PerpMetaSnapshot, all_perp_metas_json, perp_meta_snapshot_json,
};
use info_api::node115_json_string_scanner::{Output as ScanOutput, scan as scan_json_string};
use info_api::request::InfoRequestKind;
use info_api::response::L4SnapshotOptions;
use info_api::response::extended::{
    ExtraAgentEntry, FIRST_CUSTOM_MARGIN_TABLE_ID, MultiSigSignersSnapshot, PerpDexStatusSnapshot,
    SpotDeployStateSnapshot, UserRoleReply, builtin_margin_table, delegations_json,
    deploy_auction_status_json, exchange_status_json, extra_agents_json, multisig_signers_json,
    outcome_meta_json, perp_dex_limits_json, perp_dexs_json, perps_at_open_interest_cap_json,
};
use info_api::response::spot_meta::SpotMetadata;
use info_api::response::vault_summaries::{
    VaultSummary, creation_cutoff, select_vault_summaries, write_vault_summaries,
};
use info_api::router::{
    HTTP_STATUS_INTERNAL_ERROR, INFO_HTTP_PATH, RequestAccess, UserIp, check_request_access,
};
use info_api::service::SNAPSHOT_SKIPPED_PREFIX;
use node115_base::address_text::parse_address20;
use serde::de::IgnoredAny;

use crate::engine::{NodeEngine, UserRole, format_hex_20, format_hex_32};
use crate::info_request::{self, FileSnapshot, InfoRequest, Rejection, User};
use rpc_params::RpcError;
#[cfg(test)]
pub(crate) use vote_replies::outcome_meta;

/// Of both `/info` and `/evm` (`0x2a5f03b`).
pub const MAX_HTTP_BODY_BYTES: usize = EVM_RPC_MAX_BODY_BYTES;
/// Connections served at once; later ones get a 503 until capacity returns. This is a rule of this
/// server, which has a thread for each connection. #115 has none: its accept loop (`0x2a1d950`)
/// starts a task for every connection. See RE-012-i11361-evm-request-limits.
pub const MAX_CONNECTIONS: usize = 128;
const JSON: &str = "application/json";
const TEXT: &str = "text/plain; charset=utf-8";
const MAX_HTTP_HEAD_BYTES: usize = 32 * 1024;
/// Time allowed for a client to deliver a whole request.
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);
/// Bounded write timeout when rejecting an over-capacity client with 503 on the accept thread.
const BUSY_WRITE_TIMEOUT: Duration = Duration::from_millis(100);

/// Lock-free RAII connection slot tracker enforcing `MAX_CONNECTIONS`.
struct ConnectionTracker {
    active: Arc<AtomicUsize>,
    limit: usize,
}

/// Releases one connection slot on normal exit, I/O error, timeout, or worker panic.
struct ConnectionSlotGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnectionSlotGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ConnectionTracker {
    fn new(limit: usize) -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            limit,
        }
    }

    fn counter(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.active)
    }

    fn try_acquire(&self) -> Option<ConnectionSlotGuard> {
        let mut current = self.active.load(Ordering::Acquire);
        loop {
            if current >= self.limit {
                return None;
            }
            match self.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ConnectionSlotGuard {
                        active: Arc::clone(&self.active),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HttpServerConfig {
    pub bind_addr: SocketAddr,
    pub serve_info: bool,
    pub serve_evm_rpc: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status_code: u16,
    pub body: String,
}

struct ServerState {
    engine: Arc<RwLock<NodeEngine>>,
    serve_info: bool,
    serve_evm_rpc: bool,
    evm_router: MethodRouter<&'static str>,
    evm_limiter: Mutex<ExpensiveCallLimiter>,
    vault_summaries: VaultSummaries,
    shutdown: Arc<AtomicBool>,
}

/// The vault-summary cache of the #115 info handler (`C` at +0x708 of its
/// state) and the wall clock its creation filter reads.
/// See RE-012-i11361-vault-summaries.
pub(crate) struct VaultSummaries {
    /// A build this engine cannot make keeps the vault count it was tried at.
    cache: Mutex<Result<Vec<VaultSummary>, (usize, &'static str)>>,
    now_ms: fn() -> u64,
}

impl VaultSummaries {
    /// #115 builds the cache at startup (`0x2504af0`, called at `0x2aed998` and
    /// `0x2cb8fb8`) from a complete `compute_small_vault_summaries`.
    fn new(engine: &NodeEngine, now_ms: fn() -> u64) -> Self {
        Self { cache: Mutex::new(build_vault_summaries(engine)), now_ms }
    }

    /// The `vaultSummaries` reply (`0x2969340`). Only a vault count that differs
    /// from the cached record count rebuilds the records (`0x29694b4`), so `tvl`
    /// and the other fields can be older than the state, as in #115.
    fn reply(&self, engine: &NodeEngine, leader: Option<&[u8; 20]>) -> Result<String, &'static str> {
        let mut cache = self.cache.lock().expect("vault summary cache lock");
        let cached = match &*cache {
            Ok(records) => records.len(),
            Err((count, _)) => *count,
        };
        if cached != engine.vault_count() {
            *cache = build_vault_summaries(engine);
        }
        let records = cache.as_ref().map_err(|(_, reason)| *reason)?;
        // `0x294ef80`: a leader selects by leader alone; otherwise the creation
        // time must reach the wall clock less 7,200,000 ms (`0x29696c8`).
        let rows = select_vault_summaries(records, leader, creation_cutoff((self.now_ms)()));
        let mut out = Vec::new();
        write_vault_summaries(&mut out, &rows).expect("writing to memory");
        Ok(String::from_utf8(out).expect("the writer emits UTF-8"))
    }
}

/// The startup build of an engine without vaults.
#[cfg(test)]
impl Default for VaultSummaries {
    fn default() -> Self {
        Self { cache: Mutex::new(Ok(Vec::new())), now_ms: wall_clock_ms }
    }
}

fn build_vault_summaries(engine: &NodeEngine) -> Result<Vec<VaultSummary>, (usize, &'static str)> {
    engine.vault_summaries().map_err(|reason| (engine.vault_count(), reason))
}

/// `Utc::now` through `unix_millis`, as the handler reads it (`0x2969618..0x29696d3`).
fn wall_clock_ms() -> u64 {
    node115_base::time::unix_millis(&node115_base::time::utc_now())
}

/// Running pure-std localhost HTTP server with clean cooperative shutdown.
pub struct LocalHttpServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    active_connections: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl LocalHttpServer {
    pub fn start(
        engine: Arc<RwLock<NodeEngine>>,
        cfg: HttpServerConfig,
    ) -> io::Result<Self> {
        Self::start_with_clock(engine, cfg, wall_clock_ms)
    }

    /// `start` with another wall clock for the vault summaries.
    pub(crate) fn start_with_clock(
        engine: Arc<RwLock<NodeEngine>>,
        cfg: HttpServerConfig,
        now_ms: fn() -> u64,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(cfg.bind_addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;

        let mut evm_router = MethodRouter::new();
        for &m in &EVM_RPC_CORE_METHODS {
            let _ = evm_router.register(m, m);
        }
        for &m in &EVM_RPC_EXTRA_METHODS {
            let _ = evm_router.register(m, m);
        }
        let _ = evm_router.register(EVM_RPC_WRITE_FORWARD_METHOD, EVM_RPC_WRITE_FORWARD_METHOD);

        let shutdown = Arc::new(AtomicBool::new(false));
        let vault_summaries = VaultSummaries::new(&engine.read().expect("engine read lock"), now_ms);
        let state = Arc::new(ServerState {
            engine,
            vault_summaries,
            serve_info: cfg.serve_info,
            serve_evm_rpc: cfg.serve_evm_rpc,
            evm_router,
            evm_limiter: Mutex::new(ExpensiveCallLimiter::new(16, 16, 5.0, 5.0)),
            shutdown: Arc::clone(&shutdown),
        });
        let stop_flag = Arc::clone(&shutdown);
        let tracker = ConnectionTracker::new(MAX_CONNECTIONS);
        let active_connections = tracker.counter();

        let handle = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !stop_flag.load(Ordering::Relaxed) {
                // Accept errors concern one connection or a passing resource limit.
                let Ok((mut stream, peer_addr)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                workers.retain(|worker| !worker.is_finished());
                let Some(slot) = tracker.try_acquire() else {
                    let _ = stream.set_write_timeout(Some(BUSY_WRITE_TIMEOUT));
                    let _ = write_response(&mut stream, &HttpError::Busy.response(), JSON);
                    continue;
                };
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let state = Arc::clone(&state);
                let stop = Arc::clone(&stop_flag);
                if let Ok(worker) = thread::Builder::new().spawn(move || {
                    let _slot = slot;
                    let _ = handle_connection(&mut stream, peer_addr.ip(), &state, &stop);
                }) {
                    workers.push(worker);
                }
            }
            // Requests that already arrived still get their reply.
            for worker in workers {
                let _ = worker.join();
            }
        });

        Ok(Self {
            local_addr,
            shutdown,
            active_connections,
            handle: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Number of active HTTP connection slots currently held by worker threads.
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    /// Return after `POST /shutdown`, when the requests in progress are done.
    pub fn wait_until_shutdown(mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for LocalHttpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

type Response = (u16, &'static str, String);

struct Request {
    method: String,
    path: String,
    /// The first `Content-Type`, if there is one.
    content_type: Option<String>,
    /// Not read if it is longer than `MAX_HTTP_BODY_BYTES`.
    body: Option<Vec<u8>>,
}

#[derive(Debug)]
enum HttpError {
    BadRequest(&'static str),
    HeadTooLarge,
    Timeout,
    Busy,
    /// The client left, or the server stopped, before a request started.
    Closed,
}

impl HttpError {
    fn response(&self) -> Response {
        let (status, reason, detail) = match self {
            Self::BadRequest(detail) => (400, "Bad Request", *detail),
            Self::HeadTooLarge => (431, "Request Header Fields Too Large", "request head too large"),
            Self::Timeout => (408, "Request Timeout", "request incomplete"),
            Self::Busy => (503, "Service Unavailable", "too many connections"),
            Self::Closed => (400, "Bad Request", "no request"),
        };
        (status, reason, format!("{{\"error\":\"{detail}\"}}"))
    }
}

fn handle_connection(
    stream: &mut TcpStream,
    peer_ip: IpAddr,
    state: &ServerState,
    stop: &AtomicBool,
) -> io::Result<()> {
    let (response, content_type) = match read_http_request(stream, stop) {
        Ok(request) => match dispatch_request(&request, peer_ip, state) {
            Ok(response) => (response, JSON),
            Err(rejection) => {
                let (status, reason) = rejection.status();
                ((status, reason, rejection.text()), TEXT)
            }
        },
        Err(HttpError::Closed) => return Ok(()),
        Err(error) => (error.response(), JSON),
    };
    write_response(stream, &response, content_type)
}

fn write_response(
    stream: &mut TcpStream,
    response: &Response,
    content_type: &str,
) -> io::Result<()> {
    let (status, reason, body) = response;
    let reply = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(reply.as_bytes())?;
    stream.flush()
}

/// Append the next bytes, waking often enough to notice the deadline or a stop.
fn read_more(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<(), HttpError> {
    let mut chunk = [0u8; 2048];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) if buf.is_empty() => return Err(HttpError::Closed),
            Ok(0) => return Err(HttpError::BadRequest("request ended early")),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                if stop.load(Ordering::Relaxed) {
                    return Err(if buf.is_empty() {
                        HttpError::Closed
                    } else {
                        HttpError::Timeout
                    });
                }
            }
            Err(_) => return Err(HttpError::Closed),
        }
        if Instant::now() >= deadline {
            return Err(HttpError::Timeout);
        }
    }
}

fn read_http_request(
    stream: &mut TcpStream,
    stop: &AtomicBool,
) -> Result<Request, HttpError> {
    stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|_| HttpError::Closed)?;
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut buf = Vec::with_capacity(1024);
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            if pos > MAX_HTTP_HEAD_BYTES {
                return Err(HttpError::HeadTooLarge);
            }
            break pos;
        }
        if buf.len() > MAX_HTTP_HEAD_BYTES {
            return Err(HttpError::HeadTooLarge);
        }
        if Instant::now() >= deadline {
            return Err(HttpError::Timeout);
        }
        read_more(stream, &mut buf, deadline, stop)?;
    };

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HttpError::BadRequest("invalid request head"))?;
    let mut lines = head.lines();
    let mut parts = lines.next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let (mut length, mut content_type) = (None, None);
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpError::BadRequest("transfer encoding is not supported"));
        }
        if name.eq_ignore_ascii_case("content-type") && content_type.is_none() {
            content_type = Some(value.trim().to_owned());
        }
        if name.eq_ignore_ascii_case("content-length") {
            let value = value.trim();
            let parsed = value
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| value.parse::<usize>().ok())
                .flatten()
                .ok_or(HttpError::BadRequest("invalid content length"))?;
            if length.is_some_and(|seen| seen != parsed) {
                return Err(HttpError::BadRequest("conflicting content lengths"));
            }
            length = Some(parsed);
        }
    }
    let length = length.unwrap_or(0);
    if length > MAX_HTTP_BODY_BYTES {
        return Ok(Request { method, path, content_type, body: None });
    }

    let body_start = header_end + 4;
    while buf.len() - body_start < length {
        if Instant::now() >= deadline {
            return Err(HttpError::Timeout);
        }
        read_more(stream, &mut buf, deadline, stop)?;
    }
    buf.truncate(body_start + length);
    Ok(Request { method, path, content_type, body: Some(buf.split_off(body_start)) })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// The path component of an origin-form request target, without its query.
fn route_path(target: &str) -> &str {
    target.split('?').next().unwrap_or(target)
}

fn dispatch_request(
    request: &Request,
    peer_ip: IpAddr,
    state: &ServerState,
) -> Result<Response, Rejection> {
    let Request { method, path, content_type, body } = request;
    // The request target is origin-form: routing matches its path
    // component, as the axum router of #115 does, so a query string
    // (a health probe's `?ready=1`, an RPC client's `?key=...`) does
    // not turn `/health`, `/info` or `/evm` into a 404.
    let (method, path) = (method.as_str(), route_path(path));
    if method == "GET" && path == "/health" {
        let eng = state.engine.read().expect("engine read lock");
        let json = format!(
            "{{\"status\":\"ok\",\"chain\":\"{}\",\"height\":{},\"round\":{},\"committedRound\":{},\"abciStateRoot\":\"{}\",\"evmKvCount\":{},\"evmBlockGasLimit\":{},\"serveInfo\":{},\"serveEvmRpc\":{},\"livePeers\":\"disabled\",\"subsystems\":{}}}",
            eng.chain_display(),
            eng.latest_height(),
            eng.latest_round(),
            eng.committed_round(),
            eng.abci_state_root_hex(),
            eng.evm_kv_count(),
            eng.evm_block_gas_limit(),
            state.serve_info,
            state.serve_evm_rpc,
            crate::wiring::startup_crates().len(),
        );
        return Ok((200, "OK", json));
    }

    if method == "POST" && path == "/shutdown" {
        if !peer_ip.is_loopback() {
            return Ok((
                403,
                "Forbidden",
                format!("{{\"error\":\"shutdown requires loopback peer: {peer_ip}\"}}"),
            ));
        }
        state.shutdown.store(true, Ordering::Relaxed);
        return Ok((200, "OK", "{\"status\":\"shutting_down\"}".to_string()));
    }

    if method == "POST" && path == INFO_HTTP_PATH {
        if !state.serve_info {
            return Ok((
                404,
                "Not Found",
                "{\"error\":\"info server disabled\"}".to_string(),
            ));
        }
        let t0 = Instant::now();
        let content_type = content_type.as_deref();
        let body = body.as_deref().ok_or_else(|| info_request::refuse_long(content_type))?;
        let request = info_request::read(content_type, body)?;
        // No peer has a request budget: #115 looks up the weight of the request (`0x2e3fc38`)
        // and never reads it back. See RE-015-i3921-info-weight-unread-115.
        let user_ip = UserIp::from_peer(peer_ip);
        return Ok(handle_info_request(&request, user_ip.ip(), &state.engine, &state.vault_summaries));
    }

    if method == "POST" && (path == "/evm" || path == "/") {
        if !state.serve_evm_rpc {
            return Ok((
                404,
                "Not Found",
                "{\"error\":\"evm rpc disabled\"}".to_string(),
            ));
        }
        let body = body.as_deref().ok_or(Rejection::EvmBodyTooLarge)?;
        std::str::from_utf8(body).map_err(Rejection::EvmBodyNotUtf8)?;
        return Ok(handle_evm_rpc(body, state));
    }

    Ok((404, "Not Found", "{\"error\":\"not found\"}".to_string()))
}

fn unanswered(wire_name: &str, reason: &str) -> Response {
    let error = serde_json::json!({ "error": format!("{wire_name}: {reason}") });
    (HTTP_STATUS_INTERNAL_ERROR, "Internal Server Error", error.to_string())
}

fn has_builtin_main_meta(perps: &crate::perp_ledger::PerpLedger) -> bool {
    !perps.markets.is_empty()
        && perps.margin_tables.is_empty()
        && perps
            .markets
            .iter()
            .all(|market| market.margin_table > 0 && market.margin_table < BUILTIN_MARGIN_TABLE_ID_LIMIT)
}

// Main Clearinghouse +0x3d0 holds the local market indices chosen by GlobalVote::l.
// Arm 32 emits their names in BTreeSet order. An unknown market cannot be answered.
fn main_capped_perps(perps: &crate::perp_ledger::PerpLedger) -> Option<BTreeSet<String>> {
    perps
        .oi_caps
        .markets
        .iter()
        .map(|&asset| Some(perps.markets.get(usize::try_from(asset).ok()?)?.name.clone()))
        .collect()
}

fn main_perp_meta_snapshot(perps: &crate::perp_ledger::PerpLedger) -> PerpMetaSnapshot {
    // The row builder looks the global ID up in the halted set at +0x4c8 (0x2f18559), for Main as
    // for the other DEXes. See RE-012-i11361-live-vote-and-halt-replies.
    let universe = (0..)
        .zip(&perps.markets)
        .map(|(asset, market)| PerpMetaEntry {
            name: market.name.clone(),
            sz_decimals: market.sz_decimals,
            max_leverage: market.margin_table as u8,
            margin_table_id: market.margin_table,
            only_isolated: false,
            is_delisted: perps.halted.contains(&asset),
            ..PerpMetaEntry::default()
        })
        .collect();
    // Main's collateral is USDC, token index zero in this engine.
    PerpMetaSnapshot {
        universe,
        margin_tables: Vec::new(),
        collateral_token: 0,
    }
}

pub(crate) fn handle_info_request(
    request: &InfoRequest,
    peer_ip: IpAddr,
    engine: &Arc<RwLock<NodeEngine>>,
    vault_summaries: &VaultSummaries,
) -> (u16, &'static str, String) {
    let kind = request.kind();
    // Only a local client gets a file. Others get the reply of a written one (`0x2976aaf`).
    if check_request_access(kind, peer_ip) == RequestAccess::RejectedNotLocalhost {
        eprintln!("{SNAPSHOT_SKIPPED_PREFIX}{peer_ip}");
        return (200, "OK", "null".to_string());
    }

    // The #115 request arm at 0x29763cf constructs its result without a state read.
    if kind == InfoRequestKind::MaxMarketOrderNtls {
        return (200, "OK", info_api::response::max_market_order_ntls_json());
    }

    let eng = engine.read().expect("engine read lock");
    // This engine always reads fresh roles. See RE-012-i11361-agent-role
    // and RE-012-i11361-user-role. Leave unresolved lookups unsupported.
    if let InfoRequest::UserRole { user: User(address) } = request
        && let Some(role) = eng.user_role(address)
    {
        let reply = match role {
            UserRole::Agent { user } => UserRoleReply::Agent { user },
            UserRole::Vault => UserRoleReply::Vault,
            UserRole::SubAccount { master } => UserRoleReply::SubAccount { master },
            UserRole::User => UserRoleReply::User,
            UserRole::Missing => UserRoleReply::Missing,
        };
        return (200, "OK", reply.to_json());
    }

    // Only Main has a local clearinghouse. The trading section owns its
    // signed net deposit even when no user balances are present.
    if let InfoRequest::PerpDexStatus { dex } = request
        && dex.is_empty()
        && !eng.perps().markets.is_empty()
        && let Some(trading) = &eng.perps().trading
    {
        let status = PerpDexStatusSnapshot {
            total_net_deposit: crate::spot_state::decimal(trading.total_net_deposit()),
        };
        return (200, "OK", status.to_json());
    }

    // The error join `0x29754f8` of the service gives status 500 and `null` (`0x2e4a270`).
    if refused_writers::refused(request, eng.chain(), eng.perps(), eng.deployment()) {
        return (HTTP_STATUS_INTERNAL_ERROR, "Internal Server Error", "null".to_string());
    }
    if let Some(json) = refused_writers::json(request, eng.deployment()) {
        return (200, "OK", json);
    }

    let wire_name = kind.as_wire_name();
    let deployed = |dex: &str| eng.deployment().and_then(|deployment| deployment.dex(dex));
    let has_deployed = eng.deployment().is_some_and(|deployment| deployment.hip3_dexes().next().is_some());
    let payload = match request {
        // A DEX that `perpDeploy` created is known, so #115 does not refuse it. It has no trades
        // here, so no orders. Its other state is not reconstructed.
        InfoRequest::OpenOrders { dex, .. } | InfoRequest::FrontendOpenOrders { dex, .. } if deployed(dex).is_some() => {
            "[]".to_owned()
        }
        InfoRequest::Meta { dex }
            if let Some(meta) = deployed(dex).and_then(deployed_dexs::meta) =>
        {
            perp_meta_snapshot_json(&meta)
        }
        InfoRequest::MarginTable { dex, id }
            if let Some(table) = deployed(dex).and_then(|slot| deployed_dexs::margin_table(slot, *id)) =>
        {
            table.to_json()
        }
        // Row +0x4a8. No action that this engine runs moves money into a created DEX.
        InfoRequest::PerpDexStatus { dex } if deployed(dex).is_some() => {
            PerpDexStatusSnapshot { total_net_deposit: crate::spot_state::decimal(0.0) }.to_json()
        }
        // A created DEX has no accounts here.
        InfoRequest::ClearinghouseState { dex, .. } if deployed(dex).is_some() => {
            match crate::clearinghouse_state::empty_json(eng.exchange_time_ms()) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        InfoRequest::SubAccounts { user: User(user), dex } if deployed(dex).is_some() => {
            match eng.sub_accounts_on_empty_dex_json(user) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        InfoRequest::ActiveAssetData { user: User(user), coin }
            if let Some(slot) = coin.split_once(':').and_then(|(dex, _)| deployed(dex)) =>
        {
            match active_asset_data::created_json(slot, *user, coin) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        // `0x2a59830` -> `0x2ef9dd0`.
        InfoRequest::ValidatorL1Votes => match vote_replies::votes_json(eng.l1_votes()) {
            Ok(json) => json,
            Err(reason) => return unanswered(wire_name, reason),
        },
        // `0x2a588d0` -> `0x2ef49f0`.
        InfoRequest::OutcomeTemplates => match vote_replies::templates_json(eng.outcomes()) {
            Ok(json) => json,
            Err(reason) => return unanswered(wire_name, reason),
        },
        // `0x2a389f0` -> `0x2efecb0`.
        InfoRequest::OutcomeMeta => {
            let deployment = eng.deployment();
            let market = deployment.and_then(|deployment| deployment.spot_market.as_ref());
            let deployers = deployment.map(|deployment| &deployment.inputs.active_outcome_deployers);
            match vote_replies::outcome_meta(eng.outcomes(), market, eng.spot_tokens(), deployers) {
                Ok(meta) => outcome_meta_json(&meta),
                Err(reason) => return unanswered(wire_name, reason),
            }
        }
        // `0x2b7c760` -> writer `0x2f06da0`. A special status needs a post-only deadline,
        // which this engine does not have.
        InfoRequest::ExchangeStatus => exchange_status_json(None, eng.exchange_time_ms()),
        // A token has a full name, a contract, a fee share and a canonical flag, which the
        // engine does not store. Debug details are another, unknown layout. With no
        // tokens there is no per-token debug detail to load either, so
        // `includeDebugDetails` does not change the empty reply.
        InfoRequest::SpotMeta { .. } if eng.spot_tokens().is_empty() => {
            let mut out = Vec::new();
            SpotMetadata::default().write_json(&mut out).expect("writing to memory");
            String::from_utf8(out).expect("the writer emits UTF-8")
        }
        InfoRequest::SpotClearinghouseState { user: User(user), .. } => {
            match crate::spot_state::json(eng.spot_tokens(), eng.spot_user_balances(user)) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        InfoRequest::OpenOrders { user: User(user), dex }
        | InfoRequest::FrontendOpenOrders { user: User(user), dex } => {
            let frontend = kind == InfoRequestKind::FrontendOpenOrders;
            match crate::open_orders::json(&eng, user, dex, frontend) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        // Arm 12 (`0x2b7ca30` -> `0x2ed5b30`, writer `0x2f13e00`).
        InfoRequest::ActiveAssetData { user: User(user), coin }
            if !eng.perps().markets.is_empty() =>
        {
            match active_asset_data::json(eng.perps(), *user, coin) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        InfoRequest::ClearinghouseState { user: User(user), dex } if !eng.perps().markets.is_empty() => {
            match crate::clearinghouse_state::json(eng.perps(), user, dex, eng.exchange_time_ms()) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        // Rows nest the clearinghouseState and spotClearinghouseState replies of
        // each sub-account (`0x2f135d0`). See RE-012-i11361-sub-accounts.
        InfoRequest::SubAccounts { user: User(user), dex } if !eng.perps().markets.is_empty() => {
            match eng.sub_accounts_json(user, dex) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        // Rows list the clearinghouseState of each DEX the sub-account uses
        // (`0x2f13750`). See RE-012-i11361-sub-accounts2.
        InfoRequest::SubAccounts2 { user: User(user) } if !eng.perps().markets.is_empty() => {
            match eng.sub_accounts2_json(user) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        // The local ledger has only Main/USDC markets and cannot represent a
        // custom table description or a margin mode. The row builder
        // at 0x2f18430 takes maxLeverage from the zero-bound tier, without the
        // separate default-leverage clamp at 0x420adb0.
        InfoRequest::Meta { dex } if dex.is_empty() && has_builtin_main_meta(eng.perps()) => {
            perp_meta_snapshot_json(&main_perp_meta_snapshot(eng.perps()))
        }
        // Arm 36 maps the rows of all DEXes in order (0x2a36cb1, 0x237b7f0). A Main with custom tables
        // or IDs above the built-in ones has no reply here, as for `meta`.
        InfoRequest::AllPerpMetas
            if has_builtin_main_meta(eng.perps())
                && let Some(created) = eng
                    .deployment()
                    .into_iter()
                    .flat_map(|deployment| deployment.hip3_dexes())
                    .map(deployed_dexs::meta)
                    .collect::<Option<Vec<_>>>() =>
        {
            let mut metas = vec![main_perp_meta_snapshot(eng.perps())];
            metas.extend(created);
            all_perp_metas_json(&metas)
        }
        // The local ledger can establish a configured main DEX only. Custom
        // tables lack the description consumed by 0x2f138f0.
        InfoRequest::MarginTable { dex, id }
            if dex.is_empty()
                && !eng.perps().markets.is_empty()
                && *id < FIRST_CUSTOM_MARGIN_TABLE_ID =>
        {
            builtin_margin_table(*id).to_json()
        }
        InfoRequest::ApprovedBuilders { user: User(user) } => {
            let builders = eng.approved_builders_for_user(user);
            let rows: Vec<_> = builders.iter().map(format_hex_20).collect();
            serde_json::json!(rows).to_string()
        }
        InfoRequest::ExtraAgents { user: User(user) } => {
            let rows: Vec<_> = eng
                .named_agents(user)
                .into_iter()
                .map(|agent| ExtraAgentEntry {
                    name: agent.name,
                    address: parse_address20(&agent.address)
                        .expect("formatted 20-byte agent address"),
                    valid_until: agent.valid_until,
                })
                .collect();
            extra_agents_json(&rows)
        }
        InfoRequest::LeadingVaults { user: User(user) } => {
            serde_json::to_string(&eng.leading_vaults(user)).expect("vault rows serialize to memory")
        }
        // The #115 cache (`0x2969340`) over the record builder `0x2ed78c0`, the
        // filter `0x294ef80` and the writer `0x2eb9880`. A build this engine
        // cannot price is refused. See RE-012-i11361-vault-summaries.
        InfoRequest::VaultSummaries { leader } => {
            match vault_summaries.reply(&eng, leader.as_ref().map(|User(address)| address)) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, reason),
            }
        }
        // Localhost was verified above (`0x2976aaf`), and `refused_writers` has refused a path
        // over 100 bytes (`0x29739f3`). #115 calls `save_l4_snapshots` next (`0x273bd20` ->
        // `0x22b6cd0`).
        InfoRequest::FileSnapshot {
            request:
                FileSnapshot::L4Snapshots {
                    include_users,
                    include_trigger_orders,
                    coin,
                    include_l4_details,
                },
            out_path,
            include_height_in_output,
        } => {
            let options = L4SnapshotOptions {
                include_users: *include_users,
                include_trigger_orders: *include_trigger_orders,
            };
            match crate::l4_snapshot::save_http(
                &eng,
                &options,
                *include_l4_details,
                coin.as_deref(),
                *include_height_in_output,
                out_path,
            ) {
                Ok(()) => "null".to_owned(),
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        // The other arm of `0x273bd20`, which has no options. See
        // RE-012-i11361-referrer-states-file.
        InfoRequest::FileSnapshot { request: FileSnapshot::ReferrerStates, out_path, include_height_in_output } => {
            match eng.save_referrer_states_http(*include_height_in_output, out_path) {
                Ok(()) => "null".to_owned(),
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        InfoRequest::UserVaultEquities { user: User(user) } => {
            match eng.user_vault_equities(user) {
                Ok(rows) => info_api::response::extended::user_vault_equities_json(&rows),
                Err(reason) => return unanswered(wire_name, reason),
            }
        }
        // The closure `0x2a3bf20` copies the rate budget `0x2b91990` of the
        // request user. See RE-012-i11361-action-usage-charge.
        InfoRequest::UserRateLimit { user: User(user) } => eng.user_rate_limit_json(user),
        // The reader `0x297b000` and arm 21 of `0x2f00c30`, when the engine holds
        // a fee schedule. See RE-012-i11361-user-fees-state.
        InfoRequest::UserFees { user: User(user) }
            if eng.perps().trading.as_ref().is_some_and(|trading| trading.fee_tiers.is_some()) =>
        {
            match eng.user_fees_json(user) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        InfoRequest::DelegatorSummary { user: User(user) } => {
            let mut out = Vec::new();
            eng.delegator_summary(user).write_json(&mut out).expect("writing to memory");
            String::from_utf8(out).expect("the writer emits UTF-8")
        }
        InfoRequest::Delegations { user: User(user) } => delegations_json(&eng.delegation_rows(user)),
        // `0x2a4d0e0` looks the user up in `multi_sig_tracker` and clones its
        // member set and threshold. A miss is None, written as null at
        // `0x2ef776f`. See RE-012-i11361-user-to-multi-sig-signers.
        InfoRequest::UserToMultiSigSigners { user: User(user) } => {
            let signers = eng.multi_sig_signers(user).map(|signers| MultiSigSignersSnapshot {
                authorized_users: signers.members.iter().copied().collect(),
                threshold: signers.threshold,
            });
            multisig_signers_json(signers.as_ref())
        }
        // An explicit empty name selects Main (0x446afee). Its successful
        // lookup returns absent limits (0x297b919), serialized as null at
        // 0x2ef6494. Unknown names take a separate error path.
        InfoRequest::PerpDexLimits { dex } if dex.is_empty() && !eng.perps().markets.is_empty() => {
            perp_dex_limits_json(None)
        }
        InfoRequest::PerpDexLimits { dex } if deployed(dex).is_some() => {
            perp_dex_limits_json(deployed(dex).and_then(deployed_dexs::limits).as_ref())
        }
        // PerpLedger::with_exchange registers a single Main clearinghouse
        // for all loaded markets. Its row at 0x294b988 has the Main sentinel,
        // written as JSON null by 0x2eb4e63. See RE-012-i11361-main-perp-dexs.
        // The created DEXes follow it (RE-012-i11361-deployed-dex-replies).
        InfoRequest::PerpDexs if !eng.perps().markets.is_empty() || has_deployed => {
            perp_dexs_json(&deployed_dexs::rows(
                eng.deployment().into_iter().flat_map(crate::perp_deploy::Deployment::hip3_dexes),
            ))
        }
        // Of a created DEX the assets are tested (RE-012-i11361-capped-perps). It has no trades
        // here, so no open interest.
        InfoRequest::PerpsAtOpenInterestCap { dex } if deployed(dex).is_some() => {
            match deployed(dex).and_then(|slot| deployed_dexs::at_open_interest_cap(slot, &BTreeMap::new())) {
                Some(coins) => perps_at_open_interest_cap_json(&coins),
                None => return unanswered(wire_name, "a price of this DEX is not usable"),
            }
        }
        // RE-012-i11361-oi-cap-and-auction-replies and RE-010-i3919-cap-markets-vote.
        InfoRequest::PerpsAtOpenInterestCap { dex }
            if dex.is_empty() && !eng.perps().markets.is_empty() =>
        {
            match main_capped_perps(eng.perps()) {
                Some(coins) => perps_at_open_interest_cap_json(&coins),
                None => return unanswered(wire_name, "unknown capped market"),
            }
        }
        // All three deploy gas auctions (+0x4570, +0x45b0, +0x45f0) are only created by
        // `rel[0x64e6b68] = 0x3be5a00` from the refused `VoteGlobalAction` handlers. Fail closed
        // if synthetic deployment inputs carry an active auction or deployed spot tokens.
        // See RE-012-i11361-votes-auctions-and-outcome-meta.
        InfoRequest::PerpDeployAuctionStatus
            if eng.deployment().is_none_or(|d| d.inputs.auction.is_none()) =>
        {
            deploy_auction_status_json(None)
        }
        InfoRequest::SpotPairDeployAuctionStatus
            if eng
                .deployment()
                .and_then(|d| d.spot_market.as_ref())
                .is_none_or(|m| m.pairs.deploy_auction.is_none()) =>
        {
            deploy_auction_status_json(None)
        }
        InfoRequest::SpotDeployState { .. }
            if eng.deployment().is_none_or(|d| d.spot_tokens.is_none()) =>
        {
            SpotDeployStateSnapshot::default().to_json()
        }
        // A bare count of tenths of a basis point, 0 if there is no approval (`0x2f01481`).
        InfoRequest::MaxBuilderFee { user: User(user), builder: User(builder) } => {
            eng.approved_builder_fee(user, builder).unwrap_or(0).to_string()
        }
        // See RE-015-i3921-cum-ledger-writers-115.
        InfoRequest::WebData3 { user: User(user) } if !eng.perps().markets.is_empty() => {
            match web_data::web_data3(&eng, user) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, reason),
            }
        }
        // See RE-015-i3921-web-data-state-115. A request without a user has no reply.
        InfoRequest::WebData2 { user: Some(User(user)) } if has_builtin_main_meta(eng.perps()) => {
            match web_data::web_data2(&eng, user) {
                Ok(json) => json,
                Err(reason) => return unanswered(wire_name, &reason),
            }
        }
        // Ungrounded /info variants
        // stay on the unsupported path until their backing state is loaded.
        // #115 answers a failed request with 500 (`0x2e3fdeb`, `0x2e4082b`).
        _ => {
            return (
                HTTP_STATUS_INTERNAL_ERROR,
                "Internal Server Error",
                format!("{{\"error\":\"{wire_name} requires state that is not loaded\"}}"),
            );
        }
    };
    (200, "OK", payload)
}

/// Bytes of one reply (`0x2e3903e`) and of all replies of a batch (`0x2e3da67`).
const MAX_RESPONSE_BYTES: usize = 0x10_0000;

fn handle_evm_rpc(body: &[u8], state: &ServerState) -> Response {
    let single = |call: &[u8]| handle_evm_rpc_single(call, state);
    // Only a body whose first byte is `[` is a batch (`0x2e3d209`).
    let reply = if body.first() != Some(&b'[') {
        single(body)
    } else if serde_json::from_slice::<IgnoredAny>(body).is_err() {
        parse_error()
    } else {
        let calls = split_json_array_elements(body).expect("a checked array");
        refused_batch(calls.len()).unwrap_or_else(|| batch_reply(&calls, single))
    };
    (200, "OK", reply)
}

fn parse_error() -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":{JSONRPC_PARSE_ERROR},\"message\":\"Parse error\"}}}}"
    )
}

/// Every element has a reply (`0x2e3e745`). One that does not fit ends the batch with an error
/// (`0x2f1cf05`), and the calls after it are not made.
fn batch_reply(calls: &[&[u8]], mut single: impl FnMut(&[u8]) -> String) -> String {
    let mut replies = String::from("[");
    for call in calls {
        let reply = single(call);
        if replies.len() + reply.len() + 1 > MAX_RESPONSE_BYTES {
            return format!(
                r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":-32011,"message":"The batch response was too large","data":"Exceeded max limit of {MAX_RESPONSE_BYTES}"}}}}"#
            );
        }
        replies.push_str(&reply);
        replies.push(',');
    }
    replies.pop();
    replies.push(']');
    replies
}

/// The writer of a reply stops at the limit (`0x22d16f0`).
fn limited_reply(reply: String, id_json: &str) -> String {
    if reply.len() <= MAX_RESPONSE_BYTES {
        return reply;
    }
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_json},"error":{{"code":{OVERSIZED_RESPONSE_CODE},"message":"{OVERSIZED_RESPONSE_MESSAGE}","data":"Exceeded max limit of {MAX_RESPONSE_BYTES}"}}}}"#
    )
}

fn handle_evm_rpc_single(body: &[u8], state: &ServerState) -> String {
    if serde_json::from_slice::<IgnoredAny>(body).is_err() {
        return parse_error();
    }
    let mut fields: Vec<(Vec<u8>, &[u8])> = Vec::new();
    // A request can also be an array of its members in this order, and the reader for an invalid
    // request takes the ID from an array of one.
    match split_json_array_elements(body).as_deref() {
        Some(&[version, id, method, params]) => {
            let names = ["jsonrpc", "id", "method", "params"].map(|name| name.as_bytes().to_vec());
            fields.extend(names.into_iter().zip([version, id, method, params]));
        }
        Some(&[id]) => fields.push((b"id".to_vec(), id)),
        Some(_) => {}
        None => {
            json_fields(body, |key, raw| fields.push((key.to_vec(), raw)));
        }
    }
    let members = fields.iter().filter_map(|(key, raw)| match key.as_slice() {
        b"jsonrpc" => Some(Member::Version(json_string(raw).as_deref() == Some("2.0"))),
        b"id" => Some(Member::Id(response_id(raw))),
        b"method" => Some(Member::Method(json_string(raw).is_some())),
        b"params" => Some(Member::Params),
        _ => None,
    });
    if let Err(reply) = admit(members) {
        return reply;
    }
    let field = |name: &[u8]| fields.iter().find(|(key, _)| key == name).map(|(_, raw)| *raw);
    let id = field(b"id").and_then(response_id).expect("an admitted request has an id");
    let method_name = field(b"method").and_then(json_string).expect("and a method");
    limited_reply(dispatch_evm_call(field(b"params"), state, &method_name, &id), &id)
}

fn dispatch_evm_call(
    params: Option<&[u8]>,
    state: &ServerState,
    method_name: &str,
    id_json: &str,
) -> String {
    let Ok(&canonical_method) = state.evm_router.get(method_name) else {
        return format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{JSONRPC_METHOD_NOT_FOUND},\"message\":\"Method not found\"}}}}"
        );
    };

    if canonical_method == "eth_feeHistory" {
        fee_history_response(params, state, id_json)
    } else {
        match evm_result(canonical_method, params, state) {
            Ok(result) => format!("{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{result}}}"),
            Err(error) => error.response(id_json),
        }
    }
}

/// Releases an acquired `ExpensiveCallLimiter` permit on all exit paths.
struct PermitGuard<'a> {
    limiter: &'a Mutex<ExpensiveCallLimiter>,
    selector: LimiterSelector,
}

impl Drop for PermitGuard<'_> {
    fn drop(&mut self) {
        self.limiter
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .release(self.selector);
    }
}

fn evm_result(
    method: &'static str,
    params: Option<&[u8]>,
    state: &ServerState,
) -> Result<String, RpcError> {
    let eng = state.engine.read().expect("engine read lock");
    let (selector, chain_id): (u8, u64) = match eng.chain() {
        ChainName::Local => (0, 996),
        ChainName::Sandbox => (1, 997),
        ChainName::Testnet => (2, 998),
        ChainName::Mainnet => (3, 999),
    };
    Ok(match method {
        "eth_chainId" => format!("\"0x{chain_id:x}\""),
        "net_version" => format!("\"{chain_id}\""),
        "web3_clientVersion" => format!("\"hyperliquid evm {}\"", eng.chain_display()),
        "eth_blockNumber" => format!("\"0x{:x}\"", eng.evm_head()),
        "eth_syncing" => "false".to_string(),
        "eth_gasPrice" | "eth_bigBlockGasPrice" => {
            let parent = eng.latest_evm_parent_gas(method == "eth_bigBlockGasPrice");
            let quote = evm_rpc::gas_price::gas_price_quote(parent).ok_or_else(|| {
                RpcError::Log(evm_rpc::RpcError::new(
                    evm_rpc::JSONRPC_INTERNAL_ERROR,
                    evm_rpc::MSG_INTERNAL_ERROR,
                ))
            })?;
            format!(r#""0x{quote:x}""#)
        }
        "eth_usingBigBlocks" => {
            let user = state_params::address(params)?;
            eng.user_has_big_blocks(&user).to_string()
        }
        "eth_maxPriorityFeePerGas" => "\"0x0\"".to_string(),
        "eth_getBalance" => {
            // #115 decodes the block argument of the four account reads and then ignores it: the
            // current state answers for every block (RE-012-i11361-simulation-context).
            let address = state_params::address_and_block(params)?;
            format!("\"0x{:x}\"", eng.evm_balance(&address))
        }
        "eth_getBlockByNumber" => {
            let (selector, full_txs) = state_params::number_and_full(params)?;
            // #115 0x2a0bf50: pending is null without a read (0x2a0c265); every other height
            // is read without a head comparison and a missing block is -32603
            // (RE-011-i3922-block-number-missing).
            let Some(height) = evm_rpc_views::resolve_number_selector_height(selector, eng.evm_head()) else {
                return Ok("null".to_string());
            };
            if let Some(block) = eng.evm_block_at(height) {
                block.json(full_txs)
            } else {
                return Err(RpcError::Log(evm_rpc::invalid_block_height(height)));
            }
        }
        "eth_getBlockByHash" => {
            let (hash, full_txs) = state_params::hash_and_full(params)?;
            match eng.evm_block_by_hash(&hash) {
                Some(block) => block.json(full_txs),
                None => "null".to_string(),
            }
        }
        "eth_getBlockTransactionCountByNumber" => {
            let selector = state_params::number(params)?;
            let Some(height) = evm_rpc_views::resolve_number_selector_height(selector, eng.evm_head()) else {
                return Ok("null".to_string());
            };
            match eng.evm_block_at(height) {
                Some(block) => format!("\"0x{:x}\"", block.transactions.len()),
                None => return Err(RpcError::Log(evm_rpc::invalid_block_height(height))),
            }
        }
        "eth_getBlockTransactionCountByHash" => {
            let hash = state_params::hash(params)?;
            match eng.evm_block_by_hash(&hash) {
                Some(block) => format!("\"0x{:x}\"", block.transactions.len()),
                None => "null".to_string(),
            }
        }
        "eth_getTransactionByHash" => {
            let hash = state_params::hash(params)?;
            let found = eng.evm_tx_by_hash(&hash);
            found
                .and_then(|(block, tx_index, _)| block.transaction_json(tx_index))
                .unwrap_or_else(|| "null".to_string())
        }
        "eth_getTransactionByBlockNumberAndIndex" => {
            let (selector, tx_index) = state_params::number_and_index(params)?;
            let Some(height) = evm_rpc_views::resolve_number_selector_height(selector, eng.evm_head()) else {
                return Ok("null".to_string());
            };
            let Some(block) = eng.evm_block_at(height) else {
                return Err(RpcError::Log(evm_rpc::invalid_block_height(height)));
            };
            block.transaction_json(tx_index).unwrap_or_else(|| "null".to_string())
        }
        "eth_getTransactionByBlockHashAndIndex" => {
            let (hash, tx_index) = state_params::hash_and_index(params)?;
            let block = eng.evm_block_by_hash(&hash);
            block
                .and_then(|block| block.transaction_json(tx_index))
                .unwrap_or_else(|| "null".to_string())
        }
        "eth_getTransactionReceipt" => {
            let hash = state_params::hash(params)?;
            match eng.evm_receipt_by_hash(&hash) {
                Some((block, tx_index, _)) => {
                    evm_rpc_views::format_receipt_json(eng.chain(), block, tx_index)?
                }
                None => "null".to_string(),
            }
        }
        "eth_getBlockReceipts" => {
            let block = match state_params::block(params)? {
                state_params::Block::Hash(hash) => eng.evm_block_by_hash(&hash),
                state_params::Block::Number(selector) => {
                    let height = evm_rpc_views::resolve_number_selector_height(selector, eng.evm_head());
                    match height.map(|height| eng.evm_block_at(height).ok_or(height)) {
                        Some(Err(height)) => return Err(RpcError::Log(evm_rpc::invalid_block_height(height))),
                        block => block.and_then(Result::ok),
                    }
                }
            };
            match block {
                Some(block) => evm_rpc_views::format_block_receipts_json(eng.chain(), block)?,
                None => "null".to_string(),
            }
        }
        "eth_getTransactionCount" | "eth_getCode" => {
            let address = state_params::address_and_block(params)?;
            if method == "eth_getTransactionCount" {
                // The nonce of the EVM account (0x2a47710). The nonces of L1 actions are others.
                let nonce = eng.evm_account_nonce(&address).unwrap_or(0);
                format!("\"0x{nonce:x}\"")
            } else {
                let code = eng.evm_code(address).unwrap_or_default();
                let digits: String = code.iter().map(|byte| format!("{byte:02x}")).collect();
                format!("\"0x{digits}\"")
            }
        }
        "eth_getStorageAt" => {
            let (address, slot) = state_params::address_and_slot(params)?;
            // #115 looks for the account first and has 0 without one (0x43c89a0).
            let value = eng.evm_account_nonce(&address).and_then(|_| eng.evm_storage_slot(address, slot));
            format!("\"{}\"", format_hex_32(&value.unwrap_or_default()))
        }
        "eth_getLogs" => {
            let (bounds, query) = rpc_params::log_query(
                params,
                eng.evm_head(),
                |hash| eng.evm_block_number_by_hash(hash),
            )?;
            // #115 also charges spans of 10 or more to the client (`0x2502740`), but that
            // charge always returns 0, so nothing is refused here.
            let _permit = if query.needs_permit {
                let outcome = state
                    .evm_limiter
                    .lock()
                    .expect("limiter lock")
                    .try_acquire(LimiterSelector::FilterLogs);
                if outcome != PermitOutcome::Acquired {
                    return Err(RpcError::Log(evm_rpc::RpcError::new(
                        RATE_LIMITED_CODE,
                        RATE_LIMITED_MESSAGE,
                    )));
                }
                Some(PermitGuard {
                    limiter: &state.evm_limiter,
                    selector: LimiterSelector::FilterLogs,
                })
            } else {
                None
            };
            evm_rpc_views::scan_logs_for_engine(&eng, bounds, &query)?
        }
        "eth_call" | "eth_estimateGas" => {
            // #115 parses parameters before acquiring the CallOrEstimateGas permit
            // (`0x2d08962` -> `0x2a2a2dd`, RE-011-eth-call-path-115).
            let parsed = if method == "eth_call" {
                evm_call::parse_call_params(params)?
            } else {
                evm_call::parse_estimate_params(params)?
            };
            let outcome = state
                .evm_limiter
                .lock()
                .expect("limiter lock")
                .try_acquire(LimiterSelector::CallOrEstimateGas);
            if outcome != PermitOutcome::Acquired {
                return Err(RpcError::RateLimited);
            }
            let _permit = PermitGuard {
                limiter: &state.evm_limiter,
                selector: LimiterSelector::CallOrEstimateGas,
            };
            if method == "eth_call" {
                evm_call::execute_eth_call(&parsed, &eng, chain_id)?
            } else {
                evm_call::execute_eth_estimate_gas(&parsed, &eng, chain_id)?
            }
        }
        "eth_getSystemTxsByBlockNumber" => {
            let selector = state_params::number(params)?;
            // #115 `0x2a288e0` -> `0x2a0b970` -> `0x2a0bf50`: `pending` returns `null`,
            // missing height returns `-32603 invalid block height: <h>`, existing block projects
            // its system transactions via `0x232dff0` -> `0x255bc60`.
            let Some(height) = evm_rpc_views::resolve_number_selector_height(selector, eng.evm_head()) else {
                return Ok("null".to_string());
            };
            match eng.evm_block_at(height) {
                Some(block) => block.system_transactions_json(),
                None => return Err(RpcError::Log(evm_rpc::invalid_block_height(height))),
            }
        }
        "eth_getSystemTxsByBlockHash" => {
            let hash = state_params::hash(params)?;
            match eng.evm_block_by_hash(&hash) {
                Some(block) => block.system_transactions_json(),
                None => "null".to_string(),
            }
        }
        "eth_sendRawTransaction" => {
            return Err(rpc_params::send_raw_transaction(params, selector));
        }
        _ => return Err(RpcError::Unavailable(method)),
    })
}

fn fee_history_response(params: Option<&[u8]>, state: &ServerState, id_json: &str) -> String {
    let eng = state.engine.read().expect("engine read lock");
    let history = match fee_history::admit(params, || eng.evm_head()) {
        Err(error) => return error.response(id_json),
        Ok(fee_history::Admission::Empty) => FeeHistoryResult::default(),
        Ok(fee_history::Admission::History { range, rewards }) => {
            match evm_rpc_views::compute_fee_history(&eng, range, rewards.as_deref()) {
                Ok(result) => result,
                Err(error) => return error.response(id_json),
            }
        }
    };
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{history}}}")
}

/// Give each top-level member of an object to `visit`.
fn json_fields<'a>(body: &'a [u8], mut visit: impl FnMut(&[u8], &'a [u8])) -> Option<()> {
    let mut cursor = 0;
    skip_ws(body, &mut cursor);
    if body.get(cursor) != Some(&b'{') {
        return None;
    }
    cursor += 1;
    let mut scratch = Vec::new();
    loop {
        skip_ws(body, &mut cursor);
        if body.get(cursor) != Some(&b'"') {
            return None;
        }
        cursor += 1;
        scratch.clear();
        let key = match scan_json_string(body, &mut cursor, &mut scratch).ok()? {
            ScanOutput::Borrowed(key) | ScanOutput::Scratch(key) => key.to_vec(),
        };
        skip_ws(body, &mut cursor);
        if body.get(cursor) != Some(&b':') {
            return None;
        }
        cursor += 1;
        skip_ws(body, &mut cursor);
        let start = cursor;
        let mut nesting = Vec::new();
        while let Some(&byte) = body.get(cursor) {
            match byte {
                b'"' => {
                    cursor += 1;
                    scratch.clear();
                    scan_json_string(body, &mut cursor, &mut scratch).ok()?;
                }
                b'{' | b'[' => {
                    nesting.push(if byte == b'{' { b'}' } else { b']' });
                    cursor += 1;
                }
                b'}' | b']' if !nesting.is_empty() => {
                    if nesting.pop() != Some(byte) {
                        return None;
                    }
                    cursor += 1;
                }
                b',' | b'}' if nesting.is_empty() => break,
                _ => cursor += 1,
            }
        }
        if !nesting.is_empty() || cursor == start || !matches!(body.get(cursor), Some(b',' | b'}')) {
            return None;
        }
        visit(&key, body[start..cursor].trim_ascii_end());
        if body.get(cursor) != Some(&b',') {
            return Some(());
        }
        cursor += 1;
    }
}

/// Slice a validated JSON array into raw top-level element byte slices without deduplicating keys.
fn split_json_array_elements(body: &[u8]) -> Option<Vec<&[u8]>> {
    let mut cursor = 0;
    skip_ws(body, &mut cursor);
    if body.get(cursor) != Some(&b'[') {
        return None;
    }
    cursor += 1;
    skip_ws(body, &mut cursor);
    let mut elements = Vec::new();
    if body.get(cursor) == Some(&b']') {
        return Some(elements);
    }
    let mut scratch = Vec::new();
    loop {
        skip_ws(body, &mut cursor);
        let start = cursor;
        let mut nesting = Vec::new();
        while let Some(&byte) = body.get(cursor) {
            match byte {
                b'"' => {
                    cursor += 1;
                    scratch.clear();
                    scan_json_string(body, &mut cursor, &mut scratch).ok()?;
                }
                b'{' | b'[' => {
                    nesting.push(if byte == b'{' { b'}' } else { b']' });
                    cursor += 1;
                }
                b'}' | b']' if !nesting.is_empty() => {
                    if nesting.pop() != Some(byte) {
                        return None;
                    }
                    cursor += 1;
                }
                b',' | b']' if nesting.is_empty() => break,
                _ => cursor += 1,
            }
        }
        if !nesting.is_empty() || cursor == start || !matches!(body.get(cursor), Some(b',' | b']'))
        {
            return None;
        }
        elements.push(body[start..cursor].trim_ascii_end());
        if body.get(cursor) == Some(&b']') {
            return Some(elements);
        }
        cursor += 1;
    }
}

/// The ID as a reply has it: a string is decoded and written again.
fn response_id(raw: &[u8]) -> Option<String> {
    match raw {
        b"null" => Some("null".to_owned()),
        [b'0'..=b'9', ..] => Some(std::str::from_utf8(raw).ok()?.parse::<u64>().ok()?.to_string()),
        _ => serde_json::to_string(&json_string(raw)?).ok(),
    }
}

fn json_string(raw: &[u8]) -> Option<String> {
    if raw.first() != Some(&b'"') {
        return None;
    }
    let mut cursor = 1;
    let mut scratch = Vec::new();
    match scan_json_string(raw, &mut cursor, &mut scratch).ok()? {
        ScanOutput::Borrowed(bytes) | ScanOutput::Scratch(bytes) if cursor == raw.len() => {
            Some(std::str::from_utf8(bytes).ok()?.to_owned())
        }
        _ => None,
    }
}

fn skip_ws(input: &[u8], cursor: &mut usize) {
    while let Some(&b) = input.get(*cursor) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            *cursor += 1;
        } else {
            break;
        }
    }
}

/// Minimal pure-std HTTP/1.1 `GET` helper for loopback integration verification.
pub fn http_get(addr: SocketAddr, path: &str) -> io::Result<HttpResponse> {
    http_request(addr, "GET", path, "")
}

/// Minimal pure-std HTTP/1.1 `POST` helper for loopback integration verification.
pub fn http_post(addr: SocketAddr, path: &str, body: &str) -> io::Result<HttpResponse> {
    http_request(addr, "POST", path, body)
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
) -> io::Result<HttpResponse> {
    let mut stream = TcpStream::connect(addr)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"))?;
    let status_code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?;
    Ok(HttpResponse {
        status_code,
        body: resp_body.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gas_price_without_an_evm_header_uses_the_rpc_floor() {
        let dir = std::env::temp_dir().join(format!("hl-rpc-gas-floor-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
        let mut router = MethodRouter::new();
        for method in ["eth_gasPrice", "eth_bigBlockGasPrice"] {
            router.register(method, method).unwrap();
        }
        let state = ServerState {
            vault_summaries: VaultSummaries::default(),
            engine: Arc::new(RwLock::new(engine)),
            evm_router: router,
            evm_limiter: Mutex::new(ExpensiveCallLimiter::new(1, 1, 1.0, 1.0)),
            serve_info: false,
            serve_evm_rpc: true,
            shutdown: Arc::new(AtomicBool::new(false)),
        };
        let replies = ["eth_gasPrice", "eth_bigBlockGasPrice"].map(|method| {
            let body = format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":[]}}"#);
            handle_evm_rpc(body.as_bytes(), &state)
        });
        drop(state);
        std::fs::remove_dir_all(dir).unwrap();
        for reply in replies {
            assert_eq!(reply.0, 200);
            assert_eq!(reply.2, r#"{"jsonrpc":"2.0","id":7,"result":"0x5f5e100"}"#);
        }
    }

    #[test]
    fn eth_call_and_estimate_gas_parse_before_permit_and_release_on_all_outcomes() {
        let dir = std::env::temp_dir().join(format!("hl-rpc-call-limiter-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let mut engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
        let rev_addr = [0x91u8; 20];
        let rev_code = vec![0x60, 0x00, 0x60, 0x00, 0xfd];
        engine
            .evm_state_mut()
            .set_contract(rev_addr, evm::keccak256(&rev_code), rev_code);
        let halt_addr = [0x92u8; 20];
        engine
            .evm_state_mut()
            .set_contract(halt_addr, evm::keccak256(&[0xfe]), vec![0xfe]);

        let mut router = MethodRouter::new();
        for method in ["eth_call", "eth_estimateGas"] {
            router.register(method, method).unwrap();
        }
        let state = ServerState {
            vault_summaries: VaultSummaries::default(),
            engine: Arc::new(RwLock::new(engine)),
            evm_router: router,
            evm_limiter: Mutex::new(ExpensiveCallLimiter::new(1, 1, 1.0, 1.0)),
            serve_info: false,
            serve_evm_rpc: true,
            shutdown: Arc::new(AtomicBool::new(false)),
        };

        // Hold the sole CallOrEstimateGas permit externally.
        assert_eq!(
            state
                .evm_limiter
                .lock()
                .unwrap()
                .try_acquire(LimiterSelector::CallOrEstimateGas),
            PermitOutcome::Acquired
        );

        // Valid requests must be rate-limited while the permit is held.
        for method in ["eth_call", "eth_estimateGas"] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[{{"to":"0x0000000000000000000000000000000000000009"}}]}}"#
            );
            let (status, _, reply) = handle_evm_rpc(body.as_bytes(), &state);
            assert_eq!(status, 200);
            assert_eq!(
                reply,
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"rate limited"}}"#
            );

            // Malformed params fail at decode (-32602) BEFORE touching the limiter (#115).
            for bad in [
                format!(r#"{{"jsonrpc":"2.0","id":2,"method":"{method}","params":[]}}"#),
                format!(
                    r#"{{"jsonrpc":"2.0","id":2,"method":"{method}","params":[{{"gas":"0x1","gas":"0x2"}}]}}"#
                ),
            ] {
                let (_, _, bad_reply) = handle_evm_rpc(bad.as_bytes(), &state);
                assert!(
                    bad_reply.contains(r#""code":-32602"#),
                    "{method} malformed params should return -32602 before limiter: {bad_reply}"
                );
            }
        }

        // Release the external permit, then verify every outcome releases its permit (no leak).
        state
            .evm_limiter
            .lock()
            .unwrap()
            .release(LimiterSelector::CallOrEstimateGas);

        let cases = [
            // Success
            r#"{"jsonrpc":"2.0","id":10,"method":"eth_call","params":[{"to":"0x0000000000000000000000000000000000000009"}]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":11,"method":"eth_estimateGas","params":[{"to":"0x0000000000000000000000000000000000000009"}]}"#.to_string(),
            // Revert
            format!(r#"{{"jsonrpc":"2.0","id":12,"method":"eth_call","params":[{{"to":"{}"}}]}}"#, format_hex_20(&rev_addr)),
            format!(r#"{{"jsonrpc":"2.0","id":13,"method":"eth_estimateGas","params":[{{"to":"{}"}}]}}"#, format_hex_20(&rev_addr)),
            // Halt (INVALID)
            format!(r#"{{"jsonrpc":"2.0","id":14,"method":"eth_call","params":[{{"to":"{}"}}]}}"#, format_hex_20(&halt_addr)),
            format!(r#"{{"jsonrpc":"2.0","id":15,"method":"eth_estimateGas","params":[{{"to":"{}"}}]}}"#, format_hex_20(&halt_addr)),
            // Unavailable (historical block / non-empty override)
            r#"{"jsonrpc":"2.0","id":16,"method":"eth_call","params":[{"to":"0x0000000000000000000000000000000000000009"},"0x9"]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":17,"method":"eth_estimateGas","params":[{"to":"0x0000000000000000000000000000000000000009"},"latest",{"0x0000000000000000000000000000000000000009":{"balance":"0x1"}}]}"#.to_string(),
        ];
        for body in cases {
            let (status, _, reply) = handle_evm_rpc(body.as_bytes(), &state);
            assert_eq!(status, 200);
            assert!(
                !reply.contains("rate limited"),
                "permit leaked before request {body}: {reply}"
            );
        }

        // Permit pool must still be completely free after all cases.
        assert_eq!(
            state
                .evm_limiter
                .lock()
                .unwrap()
                .try_acquire(LimiterSelector::CallOrEstimateGas),
            PermitOutcome::Acquired
        );
        state
            .evm_limiter
            .lock()
            .unwrap()
            .release(LimiterSelector::CallOrEstimateGas);

        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn eth_get_logs_enforces_filter_permit_on_long_spans_and_releases_on_all_outcomes() {
        use evm::{
            EvmAccountRecord, ExecutorConfig, HyperEvmSpecId, L1Effect, Transaction, TxKind, U256,
            keccak256,
        };

        let dir = std::env::temp_dir().join(format!("hl-rpc-logs-limiter-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let mut engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();

        let alice = [0xa1u8; 20];
        let emitter = [0xe1u8; 20];
        let mut code = vec![0x63, 0xca, 0xfe, 0xba, 0xbe, 0x60, 0x00, 0x52, 0x7f];
        code.extend_from_slice(&[0x44u8; 32]);
        code.extend_from_slice(&[0x60, 0x04, 0x60, 0x1c, 0xa1, 0x00]);
        {
            let mut st = engine.evm_state_mut();
            st.set_account(
                alice,
                EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
            );
            st.set_contract(emitter, keccak256(&code), code);
        }

        // Execute EVM blocks 1 to 6.
        let mut sink: Vec<L1Effect> = Vec::new();
        for h in 0u64..=5 {
            if h > 0 {
                engine
                    .apply_block(crate::engine::NodeBlock {
                        height: h,
                        round: h * 2,
                        proposer_id: 0,
                        tx_payload: Vec::new(),
                        evm_kvs_writes: Vec::new(),
                    })
                    .unwrap();
            }
            let mut tx = Transaction::legacy(
                alice,
                TxKind::Call(emitter),
                h,
                U256::ZERO,
                Vec::new(),
                100_000,
                U256::from_u64(100_000_000),
            );
            tx.hash = [0x60 + h as u8; 32];
            engine
                .build_small_evm_block_and_apply_l1_effects(
                    1_700_000_000 + h,
                    100_000_000,
                    HyperEvmSpecId::Prague,
                    ExecutorConfig::default(),
                    &[tx],
                    None,
                    &|_, _| false,
                    &mut sink,
                )
                .unwrap();
        }

        let mut router = MethodRouter::new();
        router.register("eth_getLogs", "eth_getLogs").unwrap();
        let state = ServerState {
            vault_summaries: VaultSummaries::default(),
            engine: Arc::new(RwLock::new(engine)),
            evm_router: router,
            evm_limiter: Mutex::new(ExpensiveCallLimiter::new(1, 1, 1.0, 1.0)),
            serve_info: false,
            serve_evm_rpc: true,
            shutdown: Arc::new(AtomicBool::new(false)),
        };

        // Hold the sole FilterLogs permit externally.
        assert_eq!(
            state
                .evm_limiter
                .lock()
                .unwrap()
                .try_acquire(LimiterSelector::FilterLogs),
            PermitOutcome::Acquired
        );

        // Span == 4 (blocks 1..=5) does NOT require the FilterLogs permit (#115 0x2a2d37c).
        let short_req = r#"{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{"fromBlock":"0x1","toBlock":"0x5"}]}"#;
        let (status, _, short_reply) = handle_evm_rpc(short_req.as_bytes(), &state);
        assert_eq!(status, 200);
        let short_val: serde_json::Value = serde_json::from_str(&short_reply).unwrap();
        assert_eq!(short_val["result"].as_array().unwrap().len(), 5);

        // Span == 5 (blocks 1..=6) DOES require FilterLogs permit -> -32005 rate limited.
        let long_req = r#"{"jsonrpc":"2.0","id":2,"method":"eth_getLogs","params":[{"fromBlock":"0x1","toBlock":"0x6"}]}"#;
        let (status, _, long_reply) = handle_evm_rpc(long_req.as_bytes(), &state);
        assert_eq!(status, 200);
        assert_eq!(
            long_reply,
            r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32005,"message":"rate limited"}}"#
        );

        // Invalid range (>1000 blocks) fails at admission (-32602) BEFORE touching the limiter.
        let too_wide = r#"{"jsonrpc":"2.0","id":3,"method":"eth_getLogs","params":[{"fromBlock":"0x0","toBlock":"0x3e9"}]}"#;
        let (_, _, wide_reply) = handle_evm_rpc(too_wide.as_bytes(), &state);
        assert!(wide_reply.contains(r#""code":-32602"#), "{wide_reply}");

        // Release external permit; long span succeeds AND missing-block error also releases permit.
        state
            .evm_limiter
            .lock()
            .unwrap()
            .release(LimiterSelector::FilterLogs);

        let (_, _, ok_long) = handle_evm_rpc(long_req.as_bytes(), &state);
        let ok_val: serde_json::Value = serde_json::from_str(&ok_long).unwrap();
        assert_eq!(ok_val["result"].as_array().unwrap().len(), 6);

        // Span == 5 into missing block 7 returns -32602 "invalid block range" and releases permit.
        let missing_req = r#"{"jsonrpc":"2.0","id":4,"method":"eth_getLogs","params":[{"fromBlock":"0x2","toBlock":"0x7"}]}"#;
        let (_, _, missing_reply) = handle_evm_rpc(missing_req.as_bytes(), &state);
        assert_eq!(
            missing_reply,
            r#"{"jsonrpc":"2.0","id":4,"error":{"code":-32602,"message":"invalid block range"}}"#
        );

        // Permit must still be free (no leak on Ok or Err).
        assert_eq!(
            state
                .evm_limiter
                .lock()
                .unwrap()
                .try_acquire(LimiterSelector::FilterLogs),
            PermitOutcome::Acquired
        );
        state
            .evm_limiter
            .lock()
            .unwrap()
            .release(LimiterSelector::FilterLogs);

        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Whether `whole` has every value of `part`.
    fn contains_fields(whole: &serde_json::Value, part: &serde_json::Value) -> bool {
        use serde_json::Value::{Array, Object};
        match (whole, part) {
            (Object(whole), Object(part)) => {
                part.iter().all(|(key, value)| whole.get(key).is_some_and(|found| contains_fields(found, value)))
            }
            (Array(whole), Array(part)) => {
                whole.len() == part.len() && whole.iter().zip(part).all(|(a, b)| contains_fields(a, b))
            }
            _ => whole == part,
        }
    }

    #[test]
    fn evm_rpc_json_replies_match_evm_rpc_server_byte_for_byte() {
        use evm::{
            EvmAccountRecord, ExecutorConfig, HyperEvmSpecId, L1Effect, Transaction, TxKind, U256,
            keccak256,
        };
        use evm_rpc::{EvmRpcServer, InMemoryEvmRpcBackend};

        let dir = std::env::temp_dir().join(format!("hl-rpc-parity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();

        let alice = [0xa1u8; 20];
        let bob = [0xb2u8; 20];
        let emitter = [0xe3u8; 20];
        // SSTORE(0, 0x77) + SSTORE(1, 0x88) + LOG2(topic0=0xaa..aa, topic1=0xbb..bb, data=0x12345678)
        let mut emitter_code = vec![0x60, 0x77, 0x60, 0x00, 0x55, 0x60, 0x88, 0x60, 0x01, 0x55];
        emitter_code.extend_from_slice(&[0x63, 0x12, 0x34, 0x56, 0x78, 0x60, 0x00, 0x52]);
        emitter_code.push(0x7f);
        emitter_code.extend_from_slice(&[0xbbu8; 32]);
        emitter_code.push(0x7f);
        emitter_code.extend_from_slice(&[0xaau8; 32]);
        emitter_code.extend_from_slice(&[0x60, 0x04, 0x60, 0x1c, 0xa2, 0x00]);
        {
            let mut st = engine.evm_state_mut();
            st.set_account(
                alice,
                EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
            );
            st.set_contract(emitter, keccak256(&emitter_code), emitter_code);
        }

        let mut sink: Vec<L1Effect> = Vec::new();
        // Block 1 (Small): legacy transfer + contract deployment.
        engine
            .apply_block(crate::engine::NodeBlock {
                height: 1,
                round: 2,
                proposer_id: 0,
                tx_payload: Vec::new(),
                evm_kvs_writes: Vec::new(),
            })
            .unwrap();
        let mut tx1 = Transaction::legacy(
            alice,
            TxKind::Call(bob),
            0,
            U256::from_u64(50_000),
            Vec::new(),
            30_000,
            U256::from_u64(250_000_000),
        );
        tx1.hash = [0x11; 32];
        // Minimal initcode deploying 2 bytes `0x6000` (PUSH1 0).
        let init_code = vec![0x61, 0x60, 0x00, 0x60, 0x00, 0x52, 0x60, 0x02, 0x60, 0x1e, 0xf3];
        let mut tx2 = Transaction {
            caller: alice,
            kind: TxKind::Create,
            nonce: 1,
            value: U256::ZERO,
            data: init_code,
            gas_limit: 200_000,
            max_fee_per_gas: U256::from_u64(400_000_000),
            max_priority_fee_per_gas: U256::from_u64(75_000_000),
            access_list: Vec::new(),
            hash: [0x22; 32],
            envelope: None,
        };
        engine
            .build_small_evm_block_and_apply_l1_effects(
                1_700_000_001,
                100_000_000,
                HyperEvmSpecId::Prague,
                ExecutorConfig::default(),
                &[tx1, tx2.clone()],
                None,
                &|_, _| false,
                &mut sink,
            )
            .unwrap();

        // Block 2 (Big): EIP-1559 call emitting LOG2 + SSTORE.
        engine
            .apply_block(crate::engine::NodeBlock {
                height: 2,
                round: 4,
                proposer_id: 0,
                tx_payload: Vec::new(),
                evm_kvs_writes: Vec::new(),
            })
            .unwrap();
        tx2.nonce = 2;
        let tx3 = Transaction {
            caller: alice,
            kind: TxKind::Call(emitter),
            nonce: 2,
            value: U256::ZERO,
            data: vec![0xde, 0xad],
            gas_limit: 300_000,
            max_fee_per_gas: U256::from_u64(500_000_000),
            max_priority_fee_per_gas: U256::from_u64(60_000_000),
            access_list: Vec::new(),
            hash: [0x33; 32],
            envelope: None,
        };
        engine
            .build_big_evm_block_and_apply_l1_effects(
                1_700_000_002,
                200_000_000,
                HyperEvmSpecId::Prague,
                ExecutorConfig::default(),
                &[tx3],
                None,
                &|_, _| false,
                &mut sink,
            )
            .unwrap();

        // Attach system transactions to block 1 (leaving block 2 empty) so both populated and
        // empty `eth_getSystemTxsByBlock{Number,Hash}` responses are verified byte-for-byte.
        engine
            .record_evm_system_transactions(
                1,
                vec![
                    crate::evm_blocks::StoredEvmTx {
                        hash: [0xd1; 32],
                        from: [0x22; 20],
                        to: Some(bob),
                        value: 1_000_000,
                        gas: 21_000,
                        gas_price: 0,
                        nonce: 0,
                        input: Vec::new(),
                        dynamic_fee: None,
                        tx_type: 0,
                        signing: Default::default(),
                    },
                    crate::evm_blocks::StoredEvmTx {
                        hash: [0xd2; 32],
                        from: [0x22; 20],
                        to: Some(alice),
                        value: 2_500_000,
                        gas: 21_000,
                        gas_price: 0,
                        nonce: 1,
                        input: vec![0xab, 0xcd],
                        dynamic_fee: None,
                        tx_type: 0,
                        signing: Default::default(),
                    },
                ],
            )
            .unwrap();

        // Mirror the exact persisted blocks/txs/receipts/state into `evm_rpc::EvmRpcServer`.
        let mut backend = InMemoryEvmRpcBackend::new(ChainName::Testnet);
        backend.state = engine.evm_state().clone();
        for block in engine.evm_blocks().blocks().values() {
            backend.insert_block(block.to_rpc_block());
            for idx in 0..block.transactions.len() {
                backend.insert_tx_and_receipt(
                    block.rpc_tx(idx).unwrap(),
                    block.rpc_receipt(idx).unwrap(),
                );
            }
        }
        let mut reference = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(4, 4, 5.0, 5.0));

        let b1_hash = format_hex_32(&engine.evm_block_at(1).unwrap().hash);
        let b2_hash = format_hex_32(&engine.evm_block_at(2).unwrap().hash);
        let unknown_hash = format_hex_32(&[0xff; 32]);

        let mut router = MethodRouter::new();
        for &m in &EVM_RPC_CORE_METHODS {
            let _ = router.register(m, m);
        }
        for &m in &EVM_RPC_EXTRA_METHODS {
            let _ = router.register(m, m);
        }
        let _ = router.register(EVM_RPC_WRITE_FORWARD_METHOD, EVM_RPC_WRITE_FORWARD_METHOD);
        let state = ServerState {
            vault_summaries: VaultSummaries::default(),
            engine: Arc::new(RwLock::new(engine)),
            evm_router: router,
            evm_limiter: Mutex::new(ExpensiveCallLimiter::new(4, 4, 5.0, 5.0)),
            serve_info: false,
            serve_evm_rpc: true,
            shutdown: Arc::new(AtomicBool::new(false)),
        };

        let requests = [
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["{}","latest"]}}"#, format_hex_20(&bob)),
            format!(r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getTransactionCount","params":["{}","latest"]}}"#, format_hex_20(&alice)),
            r#"{"jsonrpc":"2.0","id":3,"method":"eth_gasPrice","params":[]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":4,"method":"eth_bigBlockGasPrice","params":[]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":5,"method":"eth_getBlockByNumber","params":["0x1",false]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":6,"method":"eth_getBlockByNumber","params":["0x1",true]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":7,"method":"eth_getBlockByNumber","params":["latest",true]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":8,"method":"eth_getBlockByNumber","params":["pending",false]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":9,"method":"eth_getBlockByNumber","params":["0x99",false]}"#.to_string(),
            format!(r#"{{"jsonrpc":"2.0","id":10,"method":"eth_getBlockByHash","params":["{b1_hash}",false]}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":11,"method":"eth_getBlockByHash","params":["{b2_hash}",true]}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":12,"method":"eth_getBlockByHash","params":["{unknown_hash}",false]}}"#),
            r#"{"jsonrpc":"2.0","id":13,"method":"eth_getBlockTransactionCountByNumber","params":["0x1"]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":14,"method":"eth_getBlockTransactionCountByNumber","params":["pending"]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":15,"method":"eth_getBlockTransactionCountByNumber","params":["0x99"]}"#.to_string(),
            format!(r#"{{"jsonrpc":"2.0","id":16,"method":"eth_getBlockTransactionCountByHash","params":["{b1_hash}"]}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":17,"method":"eth_getBlockTransactionCountByHash","params":["{unknown_hash}"]}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":18,"method":"eth_getTransactionByHash","params":["{}"]}}"#, format_hex_32(&[0x11; 32])),
            format!(r#"{{"jsonrpc":"2.0","id":19,"method":"eth_getTransactionByHash","params":["{}"]}}"#, format_hex_32(&[0x22; 32])),
            format!(r#"{{"jsonrpc":"2.0","id":20,"method":"eth_getTransactionByHash","params":["{unknown_hash}"]}}"#),
            r#"{"jsonrpc":"2.0","id":21,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x1","0x1"]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":22,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x1","0x5"]}"#.to_string(),
            format!(r#"{{"jsonrpc":"2.0","id":23,"method":"eth_getTransactionByBlockHashAndIndex","params":["{b2_hash}","0x0"]}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":24,"method":"eth_getTransactionReceipt","params":["{}"]}}"#, format_hex_32(&[0x11; 32])),
            format!(r#"{{"jsonrpc":"2.0","id":25,"method":"eth_getTransactionReceipt","params":["{}"]}}"#, format_hex_32(&[0x22; 32])),
            format!(r#"{{"jsonrpc":"2.0","id":26,"method":"eth_getTransactionReceipt","params":["{}"]}}"#, format_hex_32(&[0x33; 32])),
            format!(r#"{{"jsonrpc":"2.0","id":27,"method":"eth_getTransactionReceipt","params":["{unknown_hash}"]}}"#),
            r#"{"jsonrpc":"2.0","id":28,"method":"eth_getBlockReceipts","params":["0x1"]}"#.to_string(),
            format!(r#"{{"jsonrpc":"2.0","id":29,"method":"eth_getBlockReceipts","params":["{b2_hash}"]}}"#),
            r#"{"jsonrpc":"2.0","id":30,"method":"eth_getBlockReceipts","params":["pending"]}"#.to_string(),
            format!(r#"{{"jsonrpc":"2.0","id":31,"method":"eth_getBlockReceipts","params":["{unknown_hash}"]}}"#),
            r#"{"jsonrpc":"2.0","id":32,"method":"eth_getBlockReceipts","params":["0x99"]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":33,"method":"eth_getLogs","params":[{"fromBlock":"0x1","toBlock":"0x2"}]}"#.to_string(),
            format!(r#"{{"jsonrpc":"2.0","id":34,"method":"eth_getLogs","params":[{{"blockHash":"{b2_hash}"}}]}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":35,"method":"eth_getLogs","params":[{{"blockHash":"{unknown_hash}"}}]}}"#),
            r#"{"jsonrpc":"2.0","id":36,"method":"eth_getLogs","params":[{"fromBlock":"0x0","toBlock":"0x2"}]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":37,"method":"eth_feeHistory","params":[2,"latest",[0,25,50,75,100]]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":38,"method":"eth_feeHistory","params":[0,"latest",[90,10]]}"#.to_string(),
            // eth_getStorageAt across all #115 JsonStorageKey forms (string grammars, u64 integer,
            // 32-byte array, named params). `evm_state_tests` compares refused keys with #115.
            format!(r#"{{"jsonrpc":"2.0","id":39,"method":"eth_getStorageAt","params":["{}","0x0","latest"]}}"#, format_hex_20(&emitter)),
            format!(r#"{{"jsonrpc":"2.0","id":40,"method":"eth_getStorageAt","params":["{}","1","latest"]}}"#, format_hex_20(&emitter)),
            format!(r#"{{"jsonrpc":"2.0","id":41,"method":"eth_getStorageAt","params":["{}","0b0000_0001","latest"]}}"#, format_hex_20(&emitter)),
            format!(r#"{{"jsonrpc":"2.0","id":42,"method":"eth_getStorageAt","params":["{}","0o1","latest"]}}"#, format_hex_20(&emitter)),
            format!(r#"{{"jsonrpc":"2.0","id":43,"method":"eth_getStorageAt","params":["{}","{:064x}","latest"]}}"#, format_hex_20(&emitter), 1),
            format!(r#"{{"jsonrpc":"2.0","id":44,"method":"eth_getStorageAt","params":["{}",1,"latest"]}}"#, format_hex_20(&emitter)),
            format!(r#"{{"jsonrpc":"2.0","id":45,"method":"eth_getStorageAt","params":["{}",0,"latest"]}}"#, format_hex_20(&emitter)),
            format!(r#"{{"jsonrpc":"2.0","id":46,"method":"eth_getStorageAt","params":["{}",[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1],"latest"]}}"#, format_hex_20(&emitter)),
            format!(r#"{{"jsonrpc":"2.0","id":47,"method":"eth_getStorageAt","params":{{"address":"{}","index":1,"block_id":"latest"}}}}"#, format_hex_20(&emitter)),
            format!(r#"{{"jsonrpc":"2.0","id":48,"method":"eth_getStorageAt","params":{{"address":"{}","index":"0x0"}}}}"#, format_hex_20(&emitter)),
            // Remaining methods completing all 29/29 #115 EVM JSON-RPC endpoints.
            r#"{"jsonrpc":"2.0","id":56,"method":"eth_chainId","params":[]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":57,"method":"net_version","params":[]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":58,"method":"web3_clientVersion","params":[]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":59,"method":"eth_blockNumber","params":[]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":60,"method":"eth_syncing","params":[]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":61,"method":"eth_maxPriorityFeePerGas","params":[]}"#.to_string(),
            format!(r#"{{"jsonrpc":"2.0","id":62,"method":"eth_usingBigBlocks","params":["{}"]}}"#, format_hex_20(&alice)),
            format!(r#"{{"jsonrpc":"2.0","id":63,"method":"eth_getCode","params":["{}","latest"]}}"#, format_hex_20(&emitter)),
            r#"{"jsonrpc":"2.0","id":64,"method":"eth_getSystemTxsByBlockNumber","params":["0x1"]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":65,"method":"eth_getSystemTxsByBlockNumber","params":["0x2"]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":66,"method":"eth_getSystemTxsByBlockNumber","params":["pending"]}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":67,"method":"eth_getSystemTxsByBlockNumber","params":["0x99"]}"#.to_string(),
            format!(r#"{{"jsonrpc":"2.0","id":68,"method":"eth_getSystemTxsByBlockHash","params":["{b1_hash}"]}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":69,"method":"eth_getSystemTxsByBlockHash","params":["{b2_hash}"]}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":70,"method":"eth_getSystemTxsByBlockHash","params":["{unknown_hash}"]}}"#),
            // eth_feeHistory missing block 0 in range 0..=2 -> -32602 "invalid block range".
            r#"{"jsonrpc":"2.0","id":71,"method":"eth_feeHistory","params":[3,"latest",[]]}"#.to_string(),
            // eth_call / eth_estimateGas on EOA transfer + eth_sendRawTransaction offline refusal.
            format!(r#"{{"jsonrpc":"2.0","id":72,"method":"eth_call","params":[{{"to":"{}"}},"latest"]}}"#, format_hex_20(&bob)),
            format!(r#"{{"jsonrpc":"2.0","id":73,"method":"eth_estimateGas","params":[{{"to":"{}"}}]}}"#, format_hex_20(&bob)),
            r#"{"jsonrpc":"2.0","id":74,"method":"eth_sendRawTransaction","params":["0xdeadbeef"]}"#.to_string(),
        ];

        for req in requests {
            let (hl_status, _, hl_body) = handle_evm_rpc(req.as_bytes(), &state);
            let (ref_status, ref_body) = reference.handle_http_body(req.as_bytes());
            assert_eq!(hl_status, ref_status, "status mismatch on {req}");
            // The in-memory server shows fewer fields of blocks and transactions. The whole
            // objects are compared with #115 in tests/evm_block_seal.rs.
            if ["eth_getBlockBy", "eth_getTransactionBy", "eth_getSystemTxs"].iter().any(|m| req.contains(m)) {
                let (whole, part) = (serde_json::from_str(&hl_body).unwrap(), serde_json::from_str(&ref_body).unwrap());
                assert!(contains_fields(&whole, &part), "{req}: {hl_body} against {ref_body}");
                continue;
            }
            assert_eq!(hl_body, ref_body, "byte-for-byte JSON mismatch on {req}");
        }

        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod spot_meta_tests {
    use super::*;

    #[test]
    fn spot_meta_without_imported_market_data_returns_the_wire_object() {
        let dir = std::env::temp_dir().join(format!("hl-spot-meta-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let engine = Arc::new(RwLock::new(
            NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap(),
        ));
        for include_debug_details in [false, true] {
            let (status, _, body) = handle_info_request(
                &InfoRequest::SpotMeta { include_debug_details },
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                &engine,
                &VaultSummaries::default(),
            );
            assert_eq!(status, 200, "includeDebugDetails={include_debug_details}");
            assert_eq!(body, r#"{"universe":[],"tokens":[]}"#);
        }
        drop(engine);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn info_route_reads_the_socket_peer_and_has_no_request_budget() {
        let dir = std::env::temp_dir().join(format!("hl-info-rl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let engine = Arc::new(RwLock::new(
            NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap(),
        ));
        let state = ServerState {
            vault_summaries: VaultSummaries::default(),
            engine,
            serve_info: true,
            serve_evm_rpc: false,
            evm_router: MethodRouter::new(),
            evm_limiter: Mutex::new(ExpensiveCallLimiter::new(1, 1, 1.0, 1.0)),
            shutdown: Arc::new(AtomicBool::new(false)),
        };
        let req = |body: &str| Request {
            method: "POST".into(),
            path: INFO_HTTP_PATH.into(),
            content_type: Some("application/json".into()),
            body: Some(body.as_bytes().to_vec()),
        };
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // 200 requests of weight 60 from one client in one instant: the reply never changes.
        for body in [r#"{"type":"perpDexs"}"#, r#"{"type":"exchangeStatus"}"#] {
            let first = dispatch_request(&req(body), ip("198.51.100.10"), &state).unwrap();
            for _ in 0..200 {
                let reply = dispatch_request(&req(body), ip("198.51.100.10"), &state).unwrap();
                assert_eq!(reply.0, first.0);
            }
        }
        // A client that is not local gets the reply of a written file, and no file.
        let out = dir.join("referrers.json");
        let snapshot = serde_json::json!({
            "type": "fileSnapshot",
            "request": {"type": "referrerStates"},
            "outPath": out,
            "includeHeightInOutput": false,
        })
        .to_string();
        let r4 = dispatch_request(&req(&snapshot), ip("198.51.100.12"), &state).unwrap();
        assert_eq!((r4.0, r4.2.as_str()), (200, "null"));
        assert!(!out.exists());
        let r5 = dispatch_request(&req(&snapshot), ip("127.0.0.1"), &state).unwrap();
        assert_eq!((r5.0, r5.2.as_str()), (200, "null"));
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "[]");
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_snapshot_l4_snapshots_enforces_localhost_before_path_limit() {
        let dir = std::env::temp_dir().join(format!("hl-info-l4-peer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let engine = Arc::new(RwLock::new(
            NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap(),
        ));
        let state = ServerState {
            vault_summaries: VaultSummaries::default(),
            engine,
            serve_info: true,
            serve_evm_rpc: false,
            evm_router: MethodRouter::new(),
            evm_limiter: Mutex::new(ExpensiveCallLimiter::new(1, 1, 1.0, 1.0)),
            shutdown: Arc::new(AtomicBool::new(false)),
        };
        let req = |body: &str| Request {
            method: "POST".into(),
            path: INFO_HTTP_PATH.into(),
            content_type: Some("application/json".into()),
            body: Some(body.as_bytes().to_vec()),
        };
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // Non-local `fileSnapshot` (`l4Snapshots`) must return 200 "null" without writing
        // AND bypass the 100-byte outPath check (#115 0x2976aaf -> 0x29739f3).
        let remote_out = dir.join("remote.json");
        let l4_valid = serde_json::json!({
            "type": "fileSnapshot",
            "request": {
                "type": "l4Snapshots",
                "includeUsers": false,
                "includeTriggerOrders": false,
            },
            "outPath": remote_out.to_str().unwrap(),
            "includeHeightInOutput": false,
        })
        .to_string();
        let l4_overlong_path = serde_json::json!({
            "type": "fileSnapshot",
            "request": {
                "type": "l4Snapshots",
                "includeUsers": false,
                "includeTriggerOrders": false,
            },
            "outPath": "x".repeat(101),
            "includeHeightInOutput": false,
        })
        .to_string();
        for peer in ["198.51.100.13", "127.0.0.2", "::ffff:127.0.0.1"] {
            let resp = dispatch_request(&req(&l4_valid), ip(peer), &state).unwrap();
            assert_eq!((resp.0, resp.2.as_str()), (200, "null"), "peer {peer}");
            let over = dispatch_request(&req(&l4_overlong_path), ip(peer), &state).unwrap();
            assert_eq!((over.0, over.2.as_str()), (200, "null"), "overlong peer {peer}");
        }
        assert!(!remote_out.exists(), "non-local peer must never create snapshot file");
        // Local IPv6 `::1` IS admitted and writes the snapshot file.
        let local_v6 = dispatch_request(&req(&l4_valid), ip("::1"), &state).unwrap();
        assert_eq!((local_v6.0, local_v6.2.as_str()), (200, "null"));
        assert_eq!(std::fs::read_to_string(&remote_out).unwrap(), "[]");
        // Local IPv6 `::1` enforces the 100-byte outPath limit.
        let local_v6_over = dispatch_request(&req(&l4_overlong_path), ip("::1"), &state).unwrap();
        assert_eq!(local_v6_over.0, HTTP_STATUS_INTERNAL_ERROR);
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_packet_oversized_header_returns_431() {
        let dir = std::env::temp_dir().join(format!("hl-node-hdr-431-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let engine = Arc::new(RwLock::new(
            NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap(),
        ));
        let cfg = HttpServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            serve_info: true,
            serve_evm_rpc: false,
        };
        let server = LocalHttpServer::start(engine, cfg).unwrap();
        let addr = server.local_addr();
        let mut stream = TcpStream::connect(addr).unwrap();
        let pad = "A".repeat(MAX_HTTP_HEAD_BYTES + 256);
        let req = format!("GET /health HTTP/1.1\r\nHost: localhost\r\nX-Pad: {pad}\r\n\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = stream.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 431"), "expected 431, got: {resp}");
        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connection_tracker_releases_slots_on_drop_and_worker_panic() {
        let tracker = ConnectionTracker::new(2);
        let counter = tracker.counter();
        assert_eq!(counter.load(Ordering::Acquire), 0);

        let g1 = tracker.try_acquire().expect("slot 1");
        let g2 = tracker.try_acquire().expect("slot 2");
        assert_eq!(counter.load(Ordering::Acquire), 2);
        assert!(tracker.try_acquire().is_none(), "must reject at capacity");

        // Drop one normally -> capacity immediately returns.
        drop(g1);
        assert_eq!(counter.load(Ordering::Acquire), 1);

        // Move a slot guard into a panicking thread -> Drop must still release it on unwind.
        let g3 = tracker.try_acquire().expect("slot 3");
        assert_eq!(counter.load(Ordering::Acquire), 2);
        let panicked = thread::spawn(move || {
            let _held = g3;
            panic!("simulated worker panic while holding connection slot");
        })
        .join();
        assert!(panicked.is_err());
        assert_eq!(counter.load(Ordering::Acquire), 1);

        drop(g2);
        assert_eq!(counter.load(Ordering::Acquire), 0);
        // Full capacity is reusable.
        let _a = tracker.try_acquire().expect("reacquire 1");
        let _b = tracker.try_acquire().expect("reacquire 2");
        assert!(tracker.try_acquire().is_none());
    }

    #[test]
    fn route_path_strips_the_query_string() {
        assert_eq!(route_path("/health?ready=1"), "/health");
        assert_eq!(route_path("/info?x=1"), INFO_HTTP_PATH);
        assert_eq!(route_path("/evm?key=abc"), "/evm");
        assert_eq!(route_path("/?key=abc"), "/");
        assert_eq!(route_path("/shutdown?now=1"), "/shutdown");
        assert_eq!(route_path("/health"), "/health");
        assert_eq!(route_path("/nope?x=1"), "/nope");
    }

    #[test]
    fn shutdown_does_not_wait_full_deadline_for_stalled_slowloris_client() {
        let dir = std::env::temp_dir().join(format!(
            "hl-node-slowloris-stop-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let engine = Arc::new(RwLock::new(
            NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap(),
        ));
        let server = LocalHttpServer::start(
            engine,
            HttpServerConfig {
                bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                serve_info: true,
                serve_evm_rpc: false,
            },
        )
        .unwrap();
        let addr = server.local_addr();
        let mut slow = TcpStream::connect(addr).unwrap();
        slow.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        slow.write_all(b"POST /info HTTP/1.1\r\nHost: localhost\r\n")
            .unwrap();
        // Wait until worker has accepted and taken the slot.
        let deadline = Instant::now() + Duration::from_secs(1);
        while server.active_connections() == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(server.active_connections(), 1);

        let t0 = Instant::now();
        server.stop();
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "shutdown stalled on slowloris client: {:?}",
            t0.elapsed()
        );

        let mut resp = String::new();
        let _ = slow.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 408"), "expected 408 on stalled shutdown, got: {resp:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
