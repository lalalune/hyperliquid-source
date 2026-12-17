//! Localhost HTTP/1.1 server for node #115 `/health`, `/info` (`info-api`),
//! and `/evm` EVM JSON-RPC (`evm-rpc`).

mod fee_history;
#[cfg(test)]
mod fee_history_rpc_tests;

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use evm_rpc::{
    EVM_RPC_CORE_METHODS, EVM_RPC_EXTRA_METHODS, EVM_RPC_MAX_BODY_BYTES,
    EVM_RPC_WRITE_FORWARD_METHOD, ExpensiveCallLimiter, FeeHistoryResult, JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, LimiterSelector,
    MethodRouter, PermitOutcome, compute_fee_history_range, decode_raw_tx_hex, parse_number_text,
    validate_log_filter_limits,
};
use global_constants::ChainName;
use info_api::node115_json_string_scanner::{Output as ScanOutput, scan as scan_json_string};
use info_api::request::{InfoRequestKind, parse_info_request_kind};
use info_api::response::spot_meta::{SpotMetadata, SpotToken};
use node115_base::address_text::parse_address20;
use info_api::router::{INFO_HTTP_PATH, RequestAccess, check_request_access};
use node115_abci::abci_hash::blake3_hash;

use crate::engine::{NodeEngine, format_hex_20, format_hex_32};

const MAX_HTTP_BODY_BYTES: usize = EVM_RPC_MAX_BODY_BYTES;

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
    shutdown: Arc<AtomicBool>,
}

/// Running pure-std localhost HTTP server with clean cooperative shutdown.
pub struct LocalHttpServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LocalHttpServer {
    pub fn start(
        engine: Arc<RwLock<NodeEngine>>,
        cfg: HttpServerConfig,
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
        let state = Arc::new(ServerState {
            engine,
            serve_info: cfg.serve_info,
            serve_evm_rpc: cfg.serve_evm_rpc,
            evm_router,
            evm_limiter: Mutex::new(ExpensiveCallLimiter::new(16, 16, 5.0, 5.0)),
            shutdown: Arc::clone(&shutdown),
        });
        let stop_flag = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, peer_addr)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let _ = handle_connection(&mut stream, peer_addr.ip(), &state);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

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

enum ReadHttpRequest {
    Eof,
    PayloadTooLarge { content_len: usize },
    Ready { method: String, path: String, body: Vec<u8> },
}

fn handle_connection(
    stream: &mut TcpStream,
    peer_ip: IpAddr,
    state: &ServerState,
) -> io::Result<()> {
    let (status, reason, resp_body) = match read_http_request(stream)? {
        ReadHttpRequest::Eof => return Ok(()),
        ReadHttpRequest::PayloadTooLarge { content_len } => (
            413,
            "Payload Too Large",
            format!(
                "{{\"error\":\"request body exceeds {MAX_HTTP_BODY_BYTES} byte limit\",\"contentLength\":{content_len}}}"
            ),
        ),
        ReadHttpRequest::Ready { method, path, body } => {
            dispatch_request(&method, &path, &body, peer_ip, state)
        }
    };
    if status == 204 {
        write!(stream, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")?;
        return stream.flush();
    }
    let reply = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    stream.write_all(reply.as_bytes())?;
    stream.flush()
}

fn read_http_request(stream: &mut TcpStream) -> io::Result<ReadHttpRequest> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(ReadHttpRequest::Eof);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() > 32 * 1024 {
            return Ok(ReadHttpRequest::Eof);
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
            && let Ok(parsed) = v.trim().parse::<usize>()
        {
            if parsed > MAX_HTTP_BODY_BYTES {
                return Ok(ReadHttpRequest::PayloadTooLarge { content_len: parsed });
            }
            content_len = parsed;
        }
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Ok(ReadHttpRequest::Ready { method, path, body })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn dispatch_request(
    method: &str,
    path: &str,
    body: &[u8],
    peer_ip: IpAddr,
    state: &ServerState,
) -> (u16, &'static str, String) {
    if method == "GET" && path == "/health" {
        let eng = state.engine.read().expect("engine read lock");
        let json = format!(
            "{{\"status\":\"ok\",\"chain\":\"{}\",\"height\":{},\"round\":{},\"committedRound\":{},\"abciStateRoot\":\"{}\",\"evmKvCount\":{},\"evmBlockGasLimit\":{},\"serveInfo\":{},\"serveEvmRpc\":{},\"subsystems\":26}}",
            eng.chain_display(),
            eng.latest_height(),
            eng.latest_round(),
            eng.committed_round(),
            eng.abci_state_root_hex(),
            eng.evm_kv_count(),
            eng.evm_block_gas_limit(),
            state.serve_info,
            state.serve_evm_rpc,
        );
        return (200, "OK", json);
    }

    if method == "POST" && path == "/shutdown" {
        if !peer_ip.is_loopback() {
            return (
                403,
                "Forbidden",
                format!("{{\"error\":\"shutdown requires loopback peer: {peer_ip}\"}}"),
            );
        }
        state.shutdown.store(true, Ordering::Relaxed);
        return (200, "OK", "{\"status\":\"shutting_down\"}".to_string());
    }

    if method == "POST" && path == INFO_HTTP_PATH {
        if !state.serve_info {
            return (
                404,
                "Not Found",
                "{\"error\":\"info server disabled\"}".to_string(),
            );
        }
        return handle_info_request(body, peer_ip, &state.engine);
    }

    if method == "POST" && (path == "/evm" || path == "/") {
        if !state.serve_evm_rpc {
            return (
                404,
                "Not Found",
                "{\"error\":\"evm rpc disabled\"}".to_string(),
            );
        }
        return handle_evm_rpc(body, state);
    }

    (404, "Not Found", "{\"error\":\"not found\"}".to_string())
}

fn handle_info_request(
    body: &[u8],
    peer_ip: IpAddr,
    engine: &Arc<RwLock<NodeEngine>>,
) -> (u16, &'static str, String) {
    let kind = match parse_info_request_kind(body) {
        Ok(k) => k,
        Err(err) => {
            return (
                400,
                "Bad Request",
                format!("{{\"error\":\"invalid info request\",\"detail\":\"{err:?}\"}}"),
            );
        }
    };

    if check_request_access(kind, peer_ip) == RequestAccess::RejectedNotLocalhost {
        return (
            403,
            "Forbidden",
            format!("{{\"error\":\"not from localhost: {peer_ip}\"}}"),
        );
    }

    // The #115 request arm at 0x29763cf constructs its result without a state read.
    if kind == InfoRequestKind::MaxMarketOrderNtls {
        return (200, "OK", info_api::response::max_market_order_ntls_json());
    }

    let eng = engine.read().expect("engine read lock");
    let wire_name = kind.as_wire_name();
    let (acc_cs, ctr_cs, stg_cs) = eng.lt_hashes().checksums();
    let payload = match kind {
        InfoRequestKind::ExchangeStatus => format!(
            "{{\"type\":\"exchangeStatus\",\"chain\":\"{}\",\"height\":{},\"round\":{},\"committedRound\":{},\"abciStateRoot\":\"{}\",\"books\":{},\"activeTriggers\":{},\"activeTwaps\":{},\"beginBlockPhases\":{},\"ltHashes\":{{\"accounts\":\"{}\",\"contracts\":\"{}\",\"storage\":\"{}\"}}}}",
            eng.chain_display(),
            eng.latest_height(),
            eng.latest_round(),
            eng.committed_round(),
            eng.abci_state_root_hex(),
            eng.book_count(),
            eng.active_trigger_count(),
            eng.active_twap_count(),
            eng.last_begin_block_phases().len(),
            format_hex_32(&acc_cs),
            format_hex_32(&ctr_cs),
            format_hex_32(&stg_cs),
        ),
        InfoRequestKind::Meta | InfoRequestKind::AllPerpMetas | InfoRequestKind::PerpDexs => format!(
            "{{\"type\":\"{wire_name}\",\"chain\":\"{}\",\"height\":{},\"universe\":[],\"marginTables\":[]}}",
            eng.chain_display(),
            eng.latest_height(),
        ),
        InfoRequestKind::SpotMeta => {
            let tokens: Vec<SpotToken<'_>> = eng
                .spot_tokens()
                .iter()
                .enumerate()
                .map(|(idx, spec)| SpotToken {
                    name: spec.name.as_str(),
                    sz_decimals: spec.sz_decimals,
                    wei_decimals: spec.wei_decimals,
                    index: idx as u64,
                    token_id: [0u8; 16],
                    is_canonical: idx == 0,
                    evm_contract: None,
                    full_name: None,
                    deployer_trading_fee_share: 0.0,
                    deployer_label: None,
                })
                .collect();
            let mut out = Vec::new();
            SpotMetadata {
                universe: &[],
                tokens: &tokens,
            }
            .write_json(&mut out)
            .expect("writing spot metadata to memory");
            String::from_utf8(out).expect("spot metadata writer emits UTF-8")
        }
        InfoRequestKind::ClearinghouseState => format!(
            "{{\"type\":\"{wire_name}\",\"chain\":\"{}\",\"height\":{},\"abciStateRoot\":\"{}\",\"marginSummary\":{{\"accountValue\":\"0.0\",\"totalMarginUsed\":\"0.0\"}},\"assetPositions\":[]}}",
            eng.chain_display(),
            eng.latest_height(),
            eng.abci_state_root_hex(),
        ),
        InfoRequestKind::SpotClearinghouseState => {
            if let Some(user_str) = extract_json_string_field(body, b"user")
                && let Ok(user) = parse_address20(&user_str)
            {
                let tokens = eng.spot_tokens();
                let balances: Vec<serde_json::Value> = eng
                    .spot_user_balances(&user)
                    .into_iter()
                    .map(|(tok_idx, bal)| {
                        let coin = tokens
                            .get(tok_idx)
                            .map(|t| t.name.clone())
                            .unwrap_or_else(|| format!("@{tok_idx}"));
                        serde_json::json!({
                            "coin": coin,
                            "token": tok_idx,
                            "total": bal.total.to_string(),
                            "hold": bal.hold.to_string(),
                            "entryNtl": bal.entry_ntl.to_string(),
                        })
                    })
                    .collect();
                serde_json::json!({
                    "type": wire_name,
                    "chain": eng.chain_display(),
                    "height": eng.latest_height(),
                    "abciStateRoot": eng.abci_state_root_hex(),
                    "user": format_hex_20(&user),
                    "balances": balances,
                })
                .to_string()
            } else {
                format!(
                    "{{\"type\":\"{wire_name}\",\"chain\":\"{}\",\"height\":{},\"abciStateRoot\":\"{}\",\"marginSummary\":{{\"accountValue\":\"0.0\",\"totalMarginUsed\":\"0.0\"}},\"assetPositions\":[]}}",
                    eng.chain_display(),
                    eng.latest_height(),
                    eng.abci_state_root_hex(),
                )
            }
        }
        InfoRequestKind::OpenOrders | InfoRequestKind::FrontendOpenOrders => {
            if let Some(user_str) = extract_json_string_field(body, b"user")
                && let Ok(user) = parse_address20(&user_str)
            {
                let mut orders: Vec<serde_json::Value> = eng
                    .open_orders_for_user(&user)
                    .into_iter()
                    .map(|(asset, rec)| {
                        serde_json::json!({
                            "asset": asset,
                            "oid": rec.oid,
                            "side": if rec.side == node115_assets::pdi::Side::Bid { "B" } else { "A" },
                            "limitPx": rec.limit_px.0.to_string(),
                            "sz": rec.sz.0.to_string(),
                            "origSz": rec.orig_sz.0.to_string(),
                            "reduceOnly": rec.reduce_only,
                            "timestamp": rec.timestamp,
                            "isTrigger": false,
                        })
                    })
                    .collect();
                if kind == InfoRequestKind::FrontendOpenOrders {
                    for trig in eng.trigger_orders_for_user(&user) {
                        orders.push(serde_json::json!({
                            "oid": trig.oid,
                            "side": if trig.side == node115_assets::pdi::Side::Bid { "B" } else { "A" },
                            "limitPx": trig.limit_px.0.to_string(),
                            "sz": trig.sz.0.to_string(),
                            "reduceOnly": trig.reduce_only,
                            "timestamp": trig.timestamp,
                            "isTrigger": true,
                            "triggerPx": trig.trigger.trigger_px.0.to_string(),
                            "isPositionTpsl": trig.is_position_tpsl,
                        }));
                    }
                }
                serde_json::json!({
                    "type": wire_name,
                    "height": eng.latest_height(),
                    "user": format_hex_20(&user),
                    "activeTriggers": eng.active_trigger_count(),
                    "activeTwaps": eng.active_twap_count(),
                    "orders": orders,
                })
                .to_string()
            } else {
                format!(
                    "{{\"type\":\"{wire_name}\",\"height\":{},\"activeTriggers\":{},\"activeTwaps\":{},\"orders\":[]}}",
                    eng.latest_height(),
                    eng.active_trigger_count(),
                    eng.active_twap_count(),
                )
            }
        }
        InfoRequestKind::ApprovedBuilders => {
            if let Some(user_str) = extract_json_string_field(body, b"user")
                && let Ok(user) = parse_address20(&user_str)
            {
                let builders: Vec<serde_json::Value> = eng
                    .approved_builders_for_user(&user)
                    .into_iter()
                    .map(|(b, rate)| serde_json::json!({"builder": format_hex_20(&b), "maxFeeRate": rate}))
                    .collect();
                serde_json::json!({
                    "type": "approvedBuilders",
                    "height": eng.latest_height(),
                    "user": format_hex_20(&user),
                    "builders": builders,
                })
                .to_string()
            } else {
                format!(
                    "{{\"type\":\"approvedBuilders\",\"height\":{},\"builders\":[]}}",
                    eng.latest_height(),
                )
            }
        }
        InfoRequestKind::WebData2 => {
            let mut mids = serde_json::Map::new();
            let tokens = eng.spot_tokens();
            for (asset, mid) in eng.all_book_mids() {
                let coin = tokens
                    .get(asset as usize)
                    .map(|t| t.name.clone())
                    .unwrap_or_else(|| asset.to_string());
                mids.insert(coin, serde_json::Value::String(mid.0.to_string()));
            }
            let open_orders: Vec<serde_json::Value> = extract_json_string_field(body, b"user")
                .and_then(|s| parse_address20(&s).ok())
                .map(|user| {
                    eng.open_orders_for_user(&user)
                        .into_iter()
                        .map(|(asset, rec)| {
                            serde_json::json!({
                                "asset": asset,
                                "oid": rec.oid,
                                "side": if rec.side == node115_assets::pdi::Side::Bid { "B" } else { "A" },
                                "limitPx": rec.limit_px.0.to_string(),
                                "sz": rec.sz.0.to_string(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            serde_json::json!({
                "type": "webData2",
                "chain": eng.chain_display(),
                "height": eng.latest_height(),
                "mids": serde_json::Value::Object(mids),
                "openOrders": open_orders,
            })
            .to_string()
        }
        InfoRequestKind::DelegatorSummary | InfoRequestKind::Delegations => {
            if let Some(user_str) = extract_json_string_field(body, b"user")
                && let Ok(user) = parse_address20(&user_str)
            {
                format!(
                    "{{\"type\":\"{wire_name}\",\"height\":{},\"user\":\"{}\",\"undelegated\":{},\"userPendingWithdrawals\":{},\"pendingWithdrawalUsers\":{}}}",
                    eng.latest_height(),
                    format_hex_20(&user),
                    eng.staking_user_balance(&user),
                    eng.staking_pending_for_user(&user),
                    eng.pending_staking_withdrawals_count(),
                )
            } else {
                format!(
                    "{{\"type\":\"{wire_name}\",\"height\":{},\"pendingWithdrawalUsers\":{}}}",
                    eng.latest_height(),
                    eng.pending_staking_withdrawals_count(),
                )
            }
        }
        InfoRequestKind::MaxBuilderFee => {
            if let Some(user_str) = extract_json_string_field(body, b"user")
                && let Some(builder_str) = extract_json_string_field(body, b"builder")
                && let (Ok(user), Ok(builder)) = (parse_address20(&user_str), parse_address20(&builder_str))
            {
                let approved = eng.approved_builder_fee(&user, &builder).unwrap_or(0.0);
                serde_json::json!({
                    "type": "maxBuilderFee",
                    "height": eng.latest_height(),
                    "user": format_hex_20(&user),
                    "builder": format_hex_20(&builder),
                    "maxFeeRate": approved,
                })
                .to_string()
            } else {
                format!(
                    "{{\"type\":\"maxBuilderFee\",\"height\":{},\"maxFeeRate\":0.0}}",
                    eng.latest_height(),
                )
            }
        }
        InfoRequestKind::UserFees => format!(
            "{{\"type\":\"userFees\",\"height\":{},\"protocolFeeScalesCount\":{}}}",
            eng.latest_height(),
            node115_fees::solvency::PROTOCOL_FEE_SCALES.len(),
        ),
        InfoRequestKind::FileSnapshot => format!(
            "{{\"type\":\"fileSnapshot\",\"height\":{},\"abciStateRoot\":\"{}\",\"accountsHashChecksum\":\"{}\",\"storageHashChecksum\":\"{}\",\"restoredFrom\":{}}}",
            eng.latest_height(),
            eng.abci_state_root_hex(),
            format_hex_32(&acc_cs),
            format_hex_32(&stg_cs),
            eng.restored_from_checkpoint()
                .map_or_else(|| "null".to_string(), |h| h.to_string()),
        ),
        _ => format!(
            "{{\"type\":\"{wire_name}\",\"chain\":\"{}\",\"height\":{},\"abciStateRoot\":\"{}\",\"evmKvCount\":{}}}",
            eng.chain_display(),
            eng.latest_height(),
            eng.abci_state_root_hex(),
            eng.evm_kv_count(),
        ),
    };
    (200, "OK", payload)
}

fn handle_evm_rpc(body: &[u8], state: &ServerState) -> (u16, &'static str, String) {
    let trimmed = body.trim_ascii_start();
    if trimmed.first() == Some(&b'[') {
        let items: Vec<serde_json::Value> = match serde_json::from_slice(trimmed) {
            Ok(v) => v,
            Err(_) => {
                return (
                    200,
                    "OK",
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":{JSONRPC_PARSE_ERROR},\"message\":\"Parse error\"}}}}"
                    ),
                );
            }
        };
        if items.is_empty() {
            return (
                200,
                "OK",
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":{JSONRPC_INVALID_REQUEST},\"message\":\"Invalid Request\"}}}}"
                ),
            );
        }
        let mut replies = Vec::with_capacity(items.len());
        for item in items {
            if !item.is_object() {
                replies.push(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":{JSONRPC_INVALID_REQUEST},\"message\":\"Invalid Request\"}}}}"
                ));
                continue;
            }
            let Ok(item_bytes) = serde_json::to_vec(&item) else {
                replies.push(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":{JSONRPC_PARSE_ERROR},\"message\":\"Parse error\"}}}}"
                ));
                continue;
            };
            let (status, _, resp) = handle_evm_rpc_single(&item_bytes, state);
            if status != 204 {
                replies.push(resp);
            }
        }
        if replies.is_empty() {
            return (204, "No Content", String::new());
        }
        return (200, "OK", format!("[{}]", replies.join(",")));
    }
    handle_evm_rpc_single(body, state)
}

fn handle_evm_rpc_single(body: &[u8], state: &ServerState) -> (u16, &'static str, String) {
    let Some(method_name) = extract_json_string_field(body, b"method") else {
        return (
            200,
            "OK",
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":{JSONRPC_INVALID_PARAMS},\"message\":\"Invalid params: missing method\"}}}}"
            ),
        );
    };
    let id = json_field(body, b"id");
    let id_json = match id {
        Some(token) => match response_id(token) {
            Some(raw) => raw,
            None => return (200, "OK", r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}"#.into()),
        },
        None => "null",
    };
    let response = dispatch_evm_call(body, state, &method_name, id_json);
    if id.is_some() {
        response
    } else {
        (204, "No Content", String::new())
    }
}

fn dispatch_evm_call(
    body: &[u8],
    state: &ServerState,
    method_name: &str,
    id_json: &str,
) -> (u16, &'static str, String) {
    let Ok(&canonical_method) = state.evm_router.get(method_name) else {
        return (
            200,
            "OK",
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{JSONRPC_METHOD_NOT_FOUND},\"message\":\"Method not found\"}}}}"
            ),
        );
    };

    // Enforce `evm_rpc::ExpensiveCallLimiter` on call/estimateGas/getLogs paths.
    let maybe_selector = match canonical_method {
        "eth_call" | "eth_estimateGas" => Some(LimiterSelector::CallOrEstimateGas),
        "eth_getLogs" => Some(LimiterSelector::FilterLogs),
        _ => None,
    };
    if let Some(sel) = maybe_selector {
        let outcome = state
            .evm_limiter
            .lock()
            .expect("limiter lock")
            .try_acquire(sel);
        if outcome != PermitOutcome::Acquired {
            return (
                200,
                "OK",
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":-32000,\"message\":\"rate limited\"}}}}"
                ),
            );
        }
    }

    let eng = state.engine.read().expect("engine read lock");
    let chain_id_num: u64 = match eng.chain() {
        ChainName::Local => 996,
        ChainName::Sandbox => 997,
        ChainName::Testnet => 998,
        ChainName::Mainnet => 999,
    };
    let result_json = match canonical_method {
        "eth_chainId" => format!("\"0x{chain_id_num:x}\""),
        "net_version" => format!("\"{chain_id_num}\""),
        "web3_clientVersion" => format!("\"hyperliquid evm {}\"", eng.chain_display()),
        "eth_blockNumber" => format!("\"0x{:x}\"", eng.latest_height()),
        "eth_syncing" => "false".to_string(),
        "eth_gasPrice" | "eth_bigBlockGasPrice" => {
            // The local engine currently has no imported EVM parent header on either lane.
            format!(r#""0x{:x}""#, evm_rpc::gas_price::MIN_GAS_PRICE_WEI)
        }
        "eth_usingBigBlocks" => {
            if eng.using_big_blocks() {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        "eth_maxPriorityFeePerGas" => "\"0x0\"".to_string(),
        "eth_getBlockByNumber" => {
            let requested = match extract_nth_param_string(body, 0) {
                Some(raw) => match parse_number_text(&raw) {
                    Ok(sel) => sel.number.unwrap_or_else(|| eng.latest_height()),
                    Err(_) => {
                        return (
                            200,
                            "OK",
                            format!(
                                "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{JSONRPC_INVALID_PARAMS},\"message\":\"invalid block number\"}}}}"
                            ),
                        );
                    }
                },
                None => eng.latest_height(),
            };
            if requested > eng.latest_height() {
                "null".to_string()
            } else {
                let hash_hex = if requested == eng.latest_height() {
                    eng.abci_state_root_hex()
                } else {
                    eng.block_digest_at_height(requested)
                        .map(|d| format_hex_32(&d))
                        .unwrap_or_else(|| eng.abci_state_root_hex())
                };
                format!(
                    "{{\"number\":\"0x{requested:x}\",\"hash\":\"{hash_hex}\",\"gasLimit\":\"0x{:x}\",\"transactions\":[]}}",
                    eng.evm_block_gas_limit(),
                )
            }
        }
        "eth_getTransactionCount" => {
            let Some(addr_str) = extract_nth_param_string(body, 0) else {
                return (
                    200,
                    "OK",
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{JSONRPC_INVALID_PARAMS},\"message\":\"missing address param\"}}}}"
                    ),
                );
            };
            let Ok(addr) = parse_address20(&addr_str) else {
                return (
                    200,
                    "OK",
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{JSONRPC_INVALID_PARAMS},\"message\":\"invalid address param\"}}}}"
                    ),
                );
            };
            let nonce = eng.user_nonce(&addr).unwrap_or(0);
            format!("\"0x{nonce:x}\"")
        }
        "eth_getStorageAt" => {
            let (Some(addr_str), Some(slot_str)) = (
                extract_nth_param_string(body, 0),
                extract_nth_param_string(body, 1),
            ) else {
                return (
                    200,
                    "OK",
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{JSONRPC_INVALID_PARAMS},\"message\":\"missing address or slot param\"}}}}"
                    ),
                );
            };
            let (Ok(addr), Some(slot)) = (parse_address20(&addr_str), parse_padded_hex_32(&slot_str)) else {
                return (
                    200,
                    "OK",
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{JSONRPC_INVALID_PARAMS},\"message\":\"invalid address or slot param\"}}}}"
                    ),
                );
            };
            let word = eng.evm_storage_slot(addr, slot).unwrap_or([0u8; 32]);
            format!("\"{}\"", format_hex_32(&word))
        }
        "eth_getCode" => {
            let Some(addr_str) = extract_nth_param_string(body, 0) else {
                return (
                    200,
                    "OK",
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{JSONRPC_INVALID_PARAMS},\"message\":\"missing address param\"}}}}"
                    ),
                );
            };
            let Ok(addr) = parse_address20(&addr_str) else {
                return (
                    200,
                    "OK",
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{JSONRPC_INVALID_PARAMS},\"message\":\"invalid address param\"}}}}"
                    ),
                );
            };
            let code = eng.evm_code(addr).unwrap_or(&[]);
            format!("\"{}\"", format_hex_bytes(code))
        }
        "eth_feeHistory" => match fee_history::admit(json_field(body, b"params"), || eng.latest_height()) {
            Err(error) => return (200, "OK", error.response(id_json)),
            Ok(fee_history::Admission::Empty) => FeeHistoryResult::default().to_string(),
            Ok(fee_history::Admission::RequiresHistory) => {
                // The existing local history fixture represents only its fixed latest window.
                // Serving other historical rows needs a real EVM history reader.
                let selector = parse_number_text("latest").expect("latest selector");
                let history = match compute_fee_history_range(5, selector, eng.latest_height()) {
                    Ok(Some(range)) => FeeHistoryResult {
                        oldest_block: range.oldest_block,
                        base_fee_per_gas: vec![1_000_000_000],
                        gas_used_ratio: vec![0.0],
                        ..Default::default()
                    },
                    Ok(None) | Err(_) => FeeHistoryResult::default(),
                };
                history.to_string()
            }
        },
        "eth_getLogs" => {
            if !validate_log_filter_limits(0, [0, 0, 0, 0]) {
                return (
                    200,
                    "OK",
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{JSONRPC_INVALID_PARAMS},\"message\":\"filter limit exceeded\"}}}}"
                    ),
                );
            }
            "[]".to_string()
        }
        "eth_sendRawTransaction" => {
            let Some(raw_hex) = extract_first_param_string(body) else {
                if let Some(sel) = maybe_selector {
                    state.evm_limiter.lock().expect("limiter lock").release(sel);
                }
                return (
                    200,
                    "OK",
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{JSONRPC_INVALID_PARAMS},\"message\":\"missing raw tx hex param\"}}}}"
                    ),
                );
            };
            match decode_raw_tx_hex(raw_hex.as_bytes()) {
                Ok(decoded) => {
                    let tx_hash = blake3_hash(&decoded);
                    format!("\"{}\"", format_hex_32(&tx_hash))
                }
                Err(_) => {
                    if let Some(sel) = maybe_selector {
                        state.evm_limiter.lock().expect("limiter lock").release(sel);
                    }
                    return (
                        200,
                        "OK",
                        format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{JSONRPC_INVALID_PARAMS},\"message\":\"invalid raw tx hex\"}}}}"
                        ),
                    );
                }
            }
        }
        _ => format!(
            "{{\"method\":\"{canonical_method}\",\"blockNumber\":\"0x{:x}\",\"abciStateRoot\":\"{}\"}}",
            eng.latest_height(),
            eng.abci_state_root_hex(),
        ),
    };

    if let Some(sel) = maybe_selector {
        state.evm_limiter.lock().expect("limiter lock").release(sel);
    }

    (
        200,
        "OK",
        format!("{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{result_json}}}"),
    )
}

/// Locate an immediate member of an object, preserving the encoded value for reply IDs.
fn json_field<'a>(body: &'a [u8], target_key: &[u8]) -> Option<&'a [u8]> {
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
        let matches = match scan_json_string(body, &mut cursor, &mut scratch).ok()? {
            ScanOutput::Borrowed(key) | ScanOutput::Scratch(key) => key == target_key,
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
        if !nesting.is_empty() || cursor == start {
            return None;
        }
        if matches {
            return Some(body[start..cursor].trim_ascii_end());
        }
        if body.get(cursor) != Some(&b',') {
            return None;
        }
        cursor += 1;
    }
}

fn response_id(raw: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(raw).ok()?;
    match raw {
        b"null" | b"0" => Some(text),
        [b'1'..=b'9', ..] => text.parse::<u64>().ok().map(|_| text),
        [b'"', ..] => {
            let mut cursor = 1;
            scan_json_string(raw, &mut cursor, &mut Vec::new()).ok()?;
            (cursor == raw.len()).then_some(text)
        }
        _ => None,
    }
}

fn extract_json_string_field(body: &[u8], key: &[u8]) -> Option<String> {
    let raw = json_field(body, key)?;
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

fn extract_first_param_string(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let idx = text.find("\"params\"")?;
    let after = text[idx + 8..].trim_start();
    let after = after.strip_prefix(':')?.trim_start();
    let after = after.strip_prefix('[')?.trim_start();
    let rest = after.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_nth_param_string(body: &[u8], index: usize) -> Option<String> {
    let raw = json_field(body, b"params")?;
    let arr: Vec<serde_json::Value> = serde_json::from_slice(raw).ok()?;
    arr.get(index)?.as_str().map(ToOwned::to_owned)
}

fn parse_padded_hex_32(input: &str) -> Option<[u8; 32]> {
    let stripped = input.strip_prefix("0x").or_else(|| input.strip_prefix("0X"))?;
    if stripped.is_empty() || stripped.len() > 64 {
        return None;
    }
    let padded = format!("{stripped:0>64}");
    crate::engine::parse_hex_32(&padded)
}

fn format_hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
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
        let (status, _, body) = handle_info_request(
            br#"{"type":"spotMeta"}"#,
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &engine,
        );
        drop(engine);
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, r#"{"universe":[],"tokens":[]}"#);
    }
}
