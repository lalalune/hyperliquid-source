//! Replays all 25 offline-interpreted Linux x86-64 node #115 vectors
//! (`research/work-items/RE-011-i3922-system-tx-builder-115/vectors.jsonl`) emitted by native
//! `#115` execution of `0x232dff0` (`evm_rpc/src/evm_store.rs:627:32`) -> `0x29ba3d0` ->
//! `0x2a35640`, `0x176d6c0`, `0x16ef450`, and JSON serialization `0x255bc60` -> `0x22e0590` ->
//! `0x299df00` -> `0x22d9da0`.
//!
//! Verifies byte-for-byte parity across:
//! - Direct builder (`build_system_transactions_lazy_hash` + `format_rpc_system_transactions_json`),
//!   including lazy block header hash initialization before the empty-rows check, early-stop
//!   `(5, 0)` sentinel, bit-0 explicit `from` mask, `TxKind::Create` -> zero sender, empty-input
//!   HYPE `0x22..22` fallback, `SpotMeta.token_infos` linear scan (`0x20..idx` vs `native_token`
//!   override vs zero fallback), zero-signature RLP hashing across all 5 tx types (Legacy,
//!   EIP-2930, EIP-1559, EIP-4844, EIP-7702), `base_fee = None`, omitted `blockTimestamp`, and
//!   trailing `gasPrice` suppression rules.
//! - End-to-end HTTP JSON-RPC dispatch via `EvmRpcServer` for both
//!   `eth_getSystemTxsByBlockNumber` and `eth_getSystemTxsByBlockHash`.
//! - Async `block_query::system` bridge via `SystemTxBuilderClient`.

use std::future::{poll_fn, Future};
use std::task::{Context, Poll, Waker};

use evm::{HYPE_SYSTEM_ADDRESS, U256};
use evm_rpc::{
    block_query::{self, StoredBlock},
    block_read::{BlockReader, BlockSelector, BlockStore},
    build_system_transactions, build_system_transactions_lazy_hash, encode_erc20_transfer_calldata,
    erc20_system_address, format_rpc_system_transactions_json, legacy_zero_sig_v, parse_json,
    resolve_system_tx_sender, system_tx_hash, system_tx_rlp_signed_zero, AccessListItem,
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
    SignedAuthorizationWire, SpotTokenRegistry, SystemTxBlockHeader, SystemTxBuilderClient,
    SystemTxRow, SystemTxWire, TransactionWire, TxEip1559Wire, TxEip2930Wire, TxEip4844Wire,
    TxEip7702Wire, TxLegacyWire, ERC20_SYSTEM_ADDRESS_PREFIX, ERC20_TRANSFER_SELECTOR,
    SYSTEM_TXS_BY_BLOCK_LABEL, SYSTEM_TX_STOP_SENTINEL,
};
use global_constants::ChainName;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-011-i3922-system-tx-builder-115/vectors.jsonl");

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "odd hex length: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    unhex(text)
        .try_into()
        .unwrap_or_else(|v: Vec<u8>| panic!("expected {N} bytes, got {}", v.len()))
}

fn parse_dec_u64(val: &JsonVal) -> u64 {
    match val {
        JsonVal::Number(s) => s.parse::<u64>().expect("valid decimal u64"),
        other => panic!("expected JSON number for u64, got {other:?}"),
    }
}

fn parse_dec_u128(val: &JsonVal) -> u128 {
    match val {
        JsonVal::Number(s) => s.parse::<u128>().expect("valid decimal u128"),
        other => panic!("expected JSON number for u128, got {other:?}"),
    }
}

fn parse_dec_u256(val: &JsonVal) -> U256 {
    let JsonVal::Number(s) = val else {
        panic!("expected JSON number for U256, got {val:?}");
    };
    let mut be = [0u8; 32];
    for ch in s.bytes() {
        assert!(ch.is_ascii_digit(), "non-digit in decimal U256: {s}");
        let mut carry = (ch - b'0') as u16;
        for byte in be.iter_mut().rev() {
            let acc = (*byte as u16) * 10 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        assert_eq!(carry, 0, "decimal U256 overflow: {s}");
    }
    U256::from_be_bytes(be)
}

fn parse_opt_address(obj: &JsonVal, key: &str) -> Option<[u8; 20]> {
    match obj.get_field(key) {
        None | Some(JsonVal::Null) => None,
        Some(JsonVal::Str(s)) => Some(fixed::<20>(s)),
        other => panic!("unexpected address field {key}: {other:?}"),
    }
}

fn parse_access_list(obj: &JsonVal) -> Vec<AccessListItem> {
    let Some(JsonVal::Array(items)) = obj.get_field("access_list") else {
        return Vec::new();
    };
    items
        .iter()
        .map(|item| {
            let address = fixed::<20>(item.get_field("address").and_then(JsonVal::as_str).unwrap());
            let storage_keys = item
                .get_field("storage_keys")
                .and_then(JsonVal::as_array)
                .unwrap()
                .iter()
                .map(|k| fixed::<32>(k.as_str().unwrap()))
                .collect();
            AccessListItem {
                address,
                storage_keys,
            }
        })
        .collect()
}

fn parse_auth_list(obj: &JsonVal) -> Vec<SignedAuthorizationWire> {
    let Some(JsonVal::Array(items)) = obj.get_field("authorization_list") else {
        return Vec::new();
    };
    items
        .iter()
        .map(|item| SignedAuthorizationWire {
            chain_id: parse_dec_u256(item.get_field("chain_id").unwrap()),
            address: fixed::<20>(item.get_field("address").and_then(JsonVal::as_str).unwrap()),
            nonce: parse_dec_u64(item.get_field("nonce").unwrap()),
            y_parity: u8::try_from(parse_dec_u64(item.get_field("y_parity").unwrap())).unwrap(),
            r: parse_dec_u256(item.get_field("r").unwrap()),
            s: parse_dec_u256(item.get_field("s").unwrap()),
        })
        .collect()
}

fn parse_registry(input: &JsonVal) -> SpotTokenRegistry {
    let native_token = match input.get_field("native_token") {
        None | Some(JsonVal::Null) => None,
        Some(v) => Some(parse_dec_u64(v)),
    };
    let mut token_evm_contracts = Vec::new();
    if let Some(JsonVal::Array(list)) = input.get_field("token_list") {
        for entry in list {
            match entry {
                JsonVal::Null => token_evm_contracts.push(None),
                JsonVal::Str(h) => token_evm_contracts.push(Some(fixed::<20>(h))),
                other => panic!("unexpected token_list entry: {other:?}"),
            }
        }
    } else if let Some(JsonVal::Object(map)) = input.get_field("tokens") {
        let max_idx = map
            .iter()
            .map(|(_, v)| usize::try_from(parse_dec_u64(v)).unwrap())
            .max();
        if let Some(mx) = max_idx {
            token_evm_contracts.resize(mx + 1, None);
            for (addr_hex, idx_val) in map {
                let idx = usize::try_from(parse_dec_u64(idx_val)).unwrap();
                token_evm_contracts[idx] = Some(fixed::<20>(addr_hex));
            }
        }
    }
    SpotTokenRegistry {
        token_evm_contracts,
        native_token,
    }
}

fn parse_row(spec: &JsonVal) -> SystemTxRow {
    if matches!(spec.get_field("sentinel"), Some(JsonVal::Bool(true))) {
        return SystemTxRow::StopSentinel;
    }
    let kind = spec.get_field("kind").and_then(JsonVal::as_str).unwrap();
    let input = spec
        .get_field("input")
        .and_then(JsonVal::as_str)
        .map(unhex)
        .unwrap_or_default();
    let value = spec
        .get_field("value")
        .map(parse_dec_u256)
        .unwrap_or(U256::ZERO);
    let nonce = spec.get_field("nonce").map(parse_dec_u64).unwrap_or(0);
    let gas_limit = spec
        .get_field("gas_limit")
        .map(parse_dec_u64)
        .unwrap_or(21_000);
    let tx = match kind {
        "legacy" => {
            let chain_id = match spec.get_field("chain_id") {
                None | Some(JsonVal::Null) => None,
                Some(v) => Some(parse_dec_u64(v)),
            };
            TransactionWire::Legacy(TxLegacyWire {
                chain_id,
                nonce,
                gas_price: spec.get_field("gas_price").map(parse_dec_u128).unwrap_or(0),
                gas_limit,
                to: parse_opt_address(spec, "to"),
                value,
                input,
            })
        }
        "eip2930" => TransactionWire::Eip2930(TxEip2930Wire {
            chain_id: parse_dec_u64(spec.get_field("chain_id").unwrap()),
            nonce,
            gas_price: spec.get_field("gas_price").map(parse_dec_u128).unwrap_or(0),
            gas_limit,
            to: parse_opt_address(spec, "to"),
            value,
            access_list: parse_access_list(spec),
            input,
        }),
        "eip1559" => TransactionWire::Eip1559(TxEip1559Wire {
            chain_id: parse_dec_u64(spec.get_field("chain_id").unwrap()),
            nonce,
            gas_limit,
            max_fee_per_gas: spec.get_field("max_fee").map(parse_dec_u128).unwrap_or(0),
            max_priority_fee_per_gas: spec
                .get_field("priority_fee")
                .map(parse_dec_u128)
                .unwrap_or(0),
            to: parse_opt_address(spec, "to"),
            value,
            access_list: parse_access_list(spec),
            input,
        }),
        "eip4844" => {
            let blob_versioned_hashes = spec
                .get_field("blob_hashes")
                .and_then(JsonVal::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|h| fixed::<32>(h.as_str().unwrap()))
                        .collect()
                })
                .unwrap_or_default();
            TransactionWire::Eip4844(TxEip4844Wire {
                chain_id: parse_dec_u64(spec.get_field("chain_id").unwrap()),
                nonce,
                gas_limit,
                max_fee_per_gas: spec.get_field("max_fee").map(parse_dec_u128).unwrap_or(0),
                max_priority_fee_per_gas: spec
                    .get_field("priority_fee")
                    .map(parse_dec_u128)
                    .unwrap_or(0),
                to: parse_opt_address(spec, "to").expect("eip4844 requires to"),
                value,
                access_list: parse_access_list(spec),
                blob_versioned_hashes,
                max_fee_per_blob_gas: spec
                    .get_field("max_fee_per_blob_gas")
                    .map(parse_dec_u128)
                    .unwrap_or(0),
                input,
            })
        }
        "eip7702" => TransactionWire::Eip7702(TxEip7702Wire {
            chain_id: parse_dec_u64(spec.get_field("chain_id").unwrap()),
            nonce,
            gas_limit,
            max_fee_per_gas: spec.get_field("max_fee").map(parse_dec_u128).unwrap_or(0),
            max_priority_fee_per_gas: spec
                .get_field("priority_fee")
                .map(parse_dec_u128)
                .unwrap_or(0),
            to: parse_opt_address(spec, "to").expect("eip7702 requires to"),
            value,
            access_list: parse_access_list(spec),
            authorization_list: parse_auth_list(spec),
            input,
        }),
        other => panic!("unknown tx kind: {other}"),
    };

    let from = match (parse_opt_address(spec, "from"), spec.get_field("from_flag")) {
        (Some(addr), Some(flag)) => {
            SystemTxWire::from_raw_flag(u8::try_from(parse_dec_u64(flag)).unwrap(), addr)
        }
        (Some(addr), None) => Some(addr),
        (None, Some(flag)) => {
            SystemTxWire::from_raw_flag(u8::try_from(parse_dec_u64(flag)).unwrap(), [0u8; 20])
        }
        (None, None) => None,
    };

    SystemTxRow::from(SystemTxWire { tx, from })
}

#[test]
fn replays_all_25_native_node115_vectors_byte_for_byte() {
    let mut replayed = 0usize;
    let mut diffs = Vec::new();

    for line in VECTORS.lines() {
        let row = parse_json(line).expect("valid vector JSON");
        let name = row.get_field("name").and_then(JsonVal::as_str).unwrap();
        assert_eq!(
            row.get_field("outcome").and_then(JsonVal::as_str),
            Some("ok"),
            "vector {name} must succeed"
        );
        let input = row.get_field("input").unwrap();
        let block_number = parse_dec_u64(input.get_field("block_number").unwrap());
        let cached_hash = input
            .get_field("block_hash")
            .and_then(JsonVal::as_str)
            .map(fixed::<32>);
        let lazy_hash = input
            .get_field("lazy_block_hash")
            .and_then(JsonVal::as_str)
            .map(fixed::<32>);
        let registry = parse_registry(input);
        let rows: Vec<SystemTxRow> = input
            .get_field("rows")
            .and_then(JsonVal::as_array)
            .unwrap()
            .iter()
            .map(parse_row)
            .collect();

        let mut lazy_inits = 0u64;
        let built = build_system_transactions_lazy_hash(
            block_number,
            cached_hash,
            || {
                lazy_inits += 1;
                lazy_hash.expect("lazy_block_hash must be set when cached_hash is None")
            },
            &rows,
            &registry,
        );

        let want_inits = parse_dec_u64(row.get_field("header_inits").unwrap());
        let want_len = usize::try_from(parse_dec_u64(row.get_field("len").unwrap())).unwrap();
        let want_json = row.get_field("json").and_then(JsonVal::as_str).unwrap();
        let got_json = format_rpc_system_transactions_json(&built);

        if lazy_inits != want_inits || built.len() != want_len || got_json != want_json {
            diffs.push(format!(
                "{name}: inits {lazy_inits}/{want_inits}, len {}/{want_len}\n  got : {got_json}\n  want: {want_json}",
                built.len()
            ));
        }

        // Also replay through EvmRpcServer HTTP JSON-RPC for BOTH
        // eth_getSystemTxsByBlockNumber and eth_getSystemTxsByBlockHash.
        let effective_hash = cached_hash.or(lazy_hash).unwrap();
        let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
        backend.spot_token_registry = registry;
        backend.insert_block(RpcBlock {
            number: block_number,
            hash: effective_hash,
            parent_hash: [0u8; 32],
            timestamp: 0x6553_f107,
            is_big_block: false,
            gas_limit: 2_000_000,
            gas_used: 0,
            base_fee_per_gas: 100_000_000,
            blob_gas_used: None,
            excess_blob_gas: None,
            tx_hashes: Vec::new(),
            system_transactions: Vec::new(),
        });
        backend.insert_block_system_tx_wires(block_number, rows);
        let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(1, 1, 1.0, 1.0));

        let block_num_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getSystemTxsByBlockNumber","params":["{block_number:#x}"]}}"#
        );
        let (st_num, body_num) = srv.handle_http_body(block_num_req.as_bytes());
        let want_rpc_num = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{want_json}}}"#);
        assert_eq!(st_num, 200, "{name} byNumber HTTP status");
        assert_eq!(body_num, want_rpc_num, "{name} byNumber exact JSON-RPC reply");

        let hash_hex: String = effective_hash.iter().map(|b| format!("{b:02x}")).collect();
        let block_hash_req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getSystemTxsByBlockHash","params":["0x{hash_hex}"]}}"#
        );
        let (st_hash, body_hash) = srv.handle_http_body(block_hash_req.as_bytes());
        let want_rpc_hash = format!(r#"{{"jsonrpc":"2.0","id":2,"result":{want_json}}}"#);
        assert_eq!(st_hash, 200, "{name} byHash HTTP status");
        assert_eq!(body_hash, want_rpc_hash, "{name} byHash exact JSON-RPC reply");

        let latest_req =
            br#"{"jsonrpc":"2.0","id":3,"method":"eth_getSystemTxsByBlockNumber","params":["latest"]}"#;
        let (st_latest, body_latest) = srv.handle_http_body(latest_req);
        let want_rpc_latest = format!(r#"{{"jsonrpc":"2.0","id":3,"result":{want_json}}}"#);
        assert_eq!(st_latest, 200, "{name} latest HTTP status");
        assert_eq!(body_latest, want_rpc_latest, "{name} latest exact JSON-RPC reply");

        replayed += 1;
    }

    assert!(diffs.is_empty(), "mismatches:\n{}", diffs.join("\n"));
    assert_eq!(replayed, 25, "expected all 25 #115 vectors to replay");
}

#[test]
fn high_level_hype_and_erc20_constructors_match_node115_vectors() {
    assert_eq!(SYSTEM_TXS_BY_BLOCK_LABEL, "system_txs_by_block");
    assert_eq!(SYSTEM_TX_STOP_SENTINEL, [5, 0]);
    assert_eq!(ERC20_SYSTEM_ADDRESS_PREFIX, 0x20);
    assert_eq!(ERC20_TRANSFER_SELECTOR, [0xa9, 0x05, 0x9c, 0xbb]);

    let recipient = [0x11u8; 20];
    let token_contract = [0xaau8; 20];
    let block_hash = [0xb1u8; 32];

    // Matches vector #3 (`legacy-hype-native-mainnet`)
    let hype = SystemTxWire::native_hype_transfer(
        Some(999),
        0,
        21_000,
        recipient,
        U256::from_u128(1_000_000_000_000_000_000),
    );
    let hype_built = build_system_transactions(
        42,
        block_hash,
        &[SystemTxRow::from(hype.clone())],
        &SpotTokenRegistry::default(),
    );
    assert_eq!(hype_built.len(), 1);
    assert_eq!(hype_built[0].from, HYPE_SYSTEM_ADDRESS);
    assert_eq!(
        hype_built[0].hash,
        fixed::<32>("7ac65235b015fd146624d898627c6abdc07aa29f61209db906e0315a5fd68dee")
    );
    assert_eq!(hype_built[0].hash, system_tx_hash(&hype.tx));
    assert!(!system_tx_rlp_signed_zero(&hype.tx).is_empty());

    // Matches vector #5 (`legacy-erc20-transfer-token-150`)
    let calldata = encode_erc20_transfer_calldata(recipient, U256::from_u64(123_456));
    assert_eq!(calldata.len(), 68);
    assert_eq!(&calldata[0..4], &ERC20_TRANSFER_SELECTOR);

    let erc20 = SystemTxWire::erc20_transfer(
        Some(999),
        7,
        200_000,
        token_contract,
        recipient,
        U256::from_u64(123_456),
    );
    assert_eq!(erc20.tx.input(), calldata.as_slice());

    let mut reg = SpotTokenRegistry::default();
    reg.token_evm_contracts.resize(151, None);
    reg.token_evm_contracts[150] = Some(token_contract);
    assert_eq!(
        erc20_system_address(150),
        fixed::<20>("2000000000000000000000000000000000000096")
    );
    assert_eq!(
        erc20_system_address(0x0102),
        fixed::<20>("2000000000000000000000000000000000000102")
    );
    assert_eq!(resolve_system_tx_sender(&erc20, &reg), erc20_system_address(150));

    let erc20_built = build_system_transactions(42, block_hash, &[erc20.into()], &reg);
    assert_eq!(erc20_built.len(), 1);
    assert_eq!(erc20_built[0].from, erc20_system_address(150));
    assert_eq!(
        erc20_built[0].hash,
        fixed::<32>("2ceba06e55cd12ef10f1bac8249419cdff63f58f0c3884f3169f0ec1b887f3ec")
    );

    // Bit-0 flag semantics (0x232e2bc: test bpl, 1) and legacy v arithmetic
    for flag in 0u8..=255 {
        let got = SystemTxWire::from_raw_flag(flag, [0x77; 20]);
        assert_eq!(got.is_some(), flag & 1 != 0);
    }
    assert_eq!(legacy_zero_sig_v(None), 27);
    assert_eq!(legacy_zero_sig_v(Some(0)), 35);
    assert_eq!(legacy_zero_sig_v(Some(999)), 2033);
    assert_eq!(legacy_zero_sig_v(Some(u64::MAX)), (u64::MAX as u128) * 2 + 35);
}

#[test]
fn block_query_system_bridges_to_system_tx_builder_client() {
    #[derive(Clone)]
    struct StoredSysBlock {
        header: SystemTxBlockHeader,
        rows: Vec<SystemTxRow>,
    }

    impl StoredBlock for StoredSysBlock {
        type Core = SystemTxBlockHeader;
        type Receipts = Vec<SystemTxRow>;

        fn into_core(self) -> Self::Core {
            self.header
        }

        fn into_parts(self) -> (Self::Core, Self::Receipts) {
            (self.header, self.rows)
        }
    }

    #[derive(Clone)]
    struct MockStore {
        block: StoredSysBlock,
        fail: bool,
    }

    impl BlockReader for MockStore {
        type Block = StoredSysBlock;
        type Options = ();
        type Failure = u16;

        async fn read_block(self, number: u64, (): ()) -> Result<Self::Block, u16> {
            let mut yielded = false;
            poll_fn(|cx| {
                if !yielded {
                    yielded = true;
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else if self.fail || number != self.block.header.number {
                    Poll::Ready(Err(0x27))
                } else {
                    Poll::Ready(Ok(self.block.clone()))
                }
            })
            .await
        }
    }

    impl BlockStore for MockStore {
        type Reader = Self;
        type Error = u16;

        fn reader(&self) -> &Self {
            self
        }
    }

    fn finish<F: Future>(fut: F) -> F::Output {
        let mut fut = Box::pin(fut);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("future did not complete on second poll"),
        }
    }

    let token_contract = [0xaau8; 20];
    let mut reg = SpotTokenRegistry::default();
    reg.token_evm_contracts.resize(151, None);
    reg.token_evm_contracts[150] = Some(token_contract);

    let rows = vec![
        SystemTxWire::native_hype_transfer(Some(999), 0, 21_000, [0x11; 20], U256::from_u64(5))
            .into(),
        SystemTxWire::erc20_transfer(
            Some(999),
            1,
            200_000,
            token_contract,
            [0x33; 20],
            U256::from_u64(9),
        )
        .into(),
        SystemTxRow::StopSentinel,
        SystemTxWire::native_hype_transfer(Some(999), 2, 21_000, [0x11; 20], U256::from_u64(99))
            .into(),
    ];
    let header = SystemTxBlockHeader {
        number: 42,
        hash: [0xb1; 32],
    };
    let store = MockStore {
        block: StoredSysBlock {
            header,
            rows: rows.clone(),
        },
        fail: false,
    };
    let client = SystemTxBuilderClient::<u16>::new(&reg);

    let projected = finish(block_query::system(
        &store,
        BlockSelector::Latest,
        &client,
        42,
        (),
    ))
    .expect("store ok")
    .expect("block present");
    let direct = build_system_transactions(header.number, header.hash, &rows, &reg);
    assert_eq!(projected, direct);
    assert_eq!(projected.len(), 2);

    // Pending short-circuits before reading storage.
    let mut cx = Context::from_waker(Waker::noop());
    let pending = Box::pin(block_query::system(
        &store,
        BlockSelector::Pending,
        &client,
        42,
        (),
    ))
    .as_mut()
    .poll(&mut cx);
    assert_eq!(pending, Poll::Ready(Ok(None)));

    // Missing / failing block propagates store error.
    let err_store = MockStore { fail: true, ..store };
    assert_eq!(
        finish(block_query::system(
            &err_store,
            BlockSelector::Number(42),
            &client,
            42,
            (),
        )),
        Err(0x27)
    );
}
