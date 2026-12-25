//! Physical offsets and independent JSON vectors for the compact record paths.
use super::*;
use base::records::Writer;
use std::fs;
use std::io::{self, Write};
use std::mem::{offset_of, size_of};

const LOCAL: &str = "2026-03-08T09:59:59.987654";
const BLOCK: &str = "2025-12-31T23:59:59.999";
const NAME: &str = "X\n\"\\λ";
const KEY: &str = r#"X\n\"\\λ"#;

fn when(text: &str) -> Time {
    Time(text.parse().unwrap())
}
fn height(n: usize) -> u64 {
    [0, 9, 10, 255, 256, u32::MAX as u64, u64::MAX][n % 7]
}
fn word(n: usize) -> u8 {
    [0, 1, 15, 16, 127, 128, 254, 255][n % 8]
}
fn quoted(value: u8, width: usize) -> String {
    format!(r#""0x{}""#, format!("{value:02x}").repeat(width))
}
fn address(x: u8) -> Address {
    Address([x; 20])
}
fn digest(x: u8) -> Digest {
    Digest([x; 32])
}
fn coin() -> Coin {
    Coin(NAME.into())
}
fn item(n: usize) -> (Order, String) {
    let x = word(n);
    let k = height(n);
    let (delta, text) = match n % 4 {
        0 => (BookDiff::Remove, String::from(r#""remove""#)),
        1 => (
            BookDiff::New {
                sz: Number(3.5),
                insert_before: None,
            },
            String::from(r#"{"new":{"sz":"3.5"}}"#),
        ),
        2 => (
            BookDiff::New {
                sz: Number(3.5),
                insert_before: Some(Oid(k)),
            },
            format!(r#"{{"new":{{"sz":"3.5","insertBefore":{k}}}}}"#),
        ),
        _ => (
            BookDiff::Update {
                original: Number(2.0),
                new: Number(1.0),
            },
            String::from(r#"{"update":{"origSz":"2.0","newSz":"1.0"}}"#),
        ),
    };
    let event = Order {
        user: address(x),
        oid: Oid(k),
        coin: coin(),
        side: Side::A,
        px: Number(5.25),
        raw_book_diff: delta,
    };
    let expected = format!(
        r#"{{"user":{},"oid":{k},"coin":"{KEY}","side":"A","px":"5.25","raw_book_diff":{text}}}"#,
        quoted(x, 20)
    );
    (event, expected)
}

fn execution(n: usize) -> ((Address, Fill), String) {
    let x = word(n);
    let a = quoted(x, 20);
    let h = quoted(x, 32);
    let c = quoted(x, 16);
    let k = height(n);
    let on = |bit: usize| n & (1 << bit) != 0;
    let value = Fill {
        coin: coin(),
        px: Number(0.5),
        sz: Number(3.25),
        side: Side::B,
        time: Height(k),
        start_position: Number(-1.0),
        dir: Label("Open".into()),
        closed_pnl: Number(-0.0),
        hash: digest(x),
        oid: Oid(k),
        crossed: true.into(),
        fee: Number(0.125),
        builder_fee: Number(if on(0) { -0.0 } else { 0.0 }),
        tid: Height(42),
        cloid: on(1).then_some(Client([x; 16])),
        liquidation: on(2).then(|| Liquidation {
            liquidated_user: on(7).then(|| address(x)),
            mark_px: Number(0.5),
            method: if on(7) {
                Method::Backstop
            } else {
                Method::Market
            },
        }),
        fee_token: Coin("Y".to_owned()),
        fee_trial_escrow: Number(if on(3) { 0.25 } else { 0.0 }),
        builder: on(4).then(|| address(x)),
        twap_id: on(5).then_some(TwapId(k)),
        deployer_fee: Number(if on(6) { 0.125 } else { 0.0 }),
        priority_gas: on(7).then_some(Number(1.5)),
    };
    let mut s = format!(
        r#"[{a},{{"coin":"{KEY}","px":"0.5","sz":"3.25","side":"B","time":{k},"startPosition":"-1.0","dir":"Open","closedPnl":"0.0","hash":{h},"oid":{k},"crossed":true,"fee":"0.125""#
    );
    if on(0) {
        s.push_str(r#","builderFee":"0.0""#);
    }
    s.push_str(r#","tid":42"#);
    if on(1) {
        s.push_str(&format!(r#","cloid":{c}"#));
    }
    if on(2) {
        if on(7) {
            s.push_str(&format!(
                r#","liquidation":{{"liquidatedUser":{a},"markPx":"0.5","method":"backstop"}}"#
            ));
        } else {
            s.push_str(r#","liquidation":{"markPx":"0.5","method":"market"}"#);
        }
    }
    s.push_str(r#","feeToken":"Y""#);
    if on(3) {
        s.push_str(r#","feeTrialEscrow":"0.25""#);
    }
    if on(4) {
        s.push_str(&format!(r#","builder":{a}"#));
    }
    s.push_str(&format!(
        r#","twapId":{}"#,
        if on(5) {
            k.to_string()
        } else {
            String::from("null")
        }
    ));
    if on(6) {
        s.push_str(r#","deployerFee":"0.125""#);
    }
    if on(7) {
        s.push_str(r#","priorityGas":"1.5""#);
    }
    s.push_str("}]");
    ((address(x), value), s)
}

fn trade(n: usize) -> (Trade, String) {
    use TradeDirection::*;
    let x = word(n);
    let k = height(n);
    let user = quoted(x, 20);
    let side = || SideInfo {
        user: address(x),
        start_pos: Number(1.25),
        oid: Oid(k),
        twap_id: None,
        cloid: None,
    };
    let (tag, text) = match n % 14 {
        0 => (Na, r#""Na""#),
        1 => (LiquidatedCross(Side::A), r#"{"LiquidatedCross":"A"}"#),
        2 => (LiquidatedIsolated(Side::B), r#"{"LiquidatedIsolated":"B"}"#),
        3 => (Settlement, r#""Settlement""#),
        4 => (AutoDeleveraging, r#""AutoDeleveraging""#),
        5 => (NetChildVaultPositions, r#""NetChildVaultPositions""#),
        6 => (LiquidatedMarket, r#""LiquidatedMarket""#),
        7 => (SpotDustConversion, r#""SpotDustConversion""#),
        8 => (BoleBackstopLiquidation, r#""BoleBackstopLiquidation""#),
        9 => (BolePartialLiquidation, r#""BolePartialLiquidation""#),
        10 => (
            OutcomeUserAction(OutcomeAction::SplitOutcome),
            r#"{"OutcomeUserAction":"SplitOutcome"}"#,
        ),
        11 => (
            OutcomeUserAction(OutcomeAction::MergeOutcome),
            r#"{"OutcomeUserAction":"MergeOutcome"}"#,
        ),
        12 => (
            OutcomeUserAction(OutcomeAction::NegateOutcome),
            r#"{"OutcomeUserAction":"NegateOutcome"}"#,
        ),
        _ => (
            OutcomeUserAction(OutcomeAction::MergeQuestion),
            r#"{"OutcomeUserAction":"MergeQuestion"}"#,
        ),
    };
    let value = Trade {
        coin: coin(),
        side: Side::A,
        time: when(BLOCK),
        px: Number(2.5),
        sz: Number(3.0),
        hash: digest(x),
        trade_dir_override: tag,
        side_info: [side(), side()],
    };
    let info =
        format!(r#"{{"user":{user},"start_pos":"1.25","oid":{k},"twap_id":null,"cloid":null}}"#);
    let expected = format!(
        r#"{{"coin":"{KEY}","side":"A","time":"{BLOCK}","px":"2.5","sz":"3.0","hash":{},"trade_dir_override":{text},"side_info":[{info},{info}]}}"#,
        quoted(x, 32)
    );
    (value, expected)
}

fn twap(n: usize) -> (Twap, String) {
    use TwapStatus::*;
    let x = word(n);
    let k = height(n);
    let (status, s) = match n % 6 {
        0 => (Activated, r#""activated""#),
        1 => (Terminated, r#""terminated""#),
        2 => (Finished, r#""finished""#),
        3 => (Error(NAME.into()), r#"{"error":"X\n\"\\λ"}"#),
        4 => (WaitingForTrigger, r#""waitingForTrigger""#),
        _ => (Stopped, r#""stopped""#),
    };
    let some = n % 2 != 0;
    let state = TwapState {
        coin: coin(),
        user: address(x),
        side: Side::B,
        sz: Number(3.0),
        executed_sz: Number(1.0),
        executed_ntl: Number(5.0),
        minutes: Height(12),
        reduce_only: false.into(),
        randomize: true.into(),
        timestamp: Height(k),
        trigger: some.then(|| Trigger {
            px: Number(1.25),
            above: true.into(),
        }),
        stop_px: some.then_some(Number(0.25)),
    };
    let trigger = if some {
        r#"{"px":"1.25","above":true},"stopPx":"0.25""#
    } else {
        r#"null,"stopPx":null"#
    };
    let want = format!(
        r#"{{"time":"{BLOCK}","twap_id":{k},"state":{{"coin":"{KEY}","user":{},"side":"B","sz":"3.0","executedSz":"1.0","executedNtl":"5.0","minutes":12,"reduceOnly":false,"randomize":true,"timestamp":{k},"trigger":{trigger}}},"status":{s}}}"#,
        quoted(x, 20)
    );
    (
        Twap {
            state,
            status,
            twap_id: TwapId(k),
            time: when(BLOCK),
        },
        want,
    )
}

fn state(n: usize) -> (OrderState, String) {
    let values = [
        (Status::Open, "open"),
        (Status::Filled, "filled"),
        (Status::Canceled, "canceled"),
        (Status::Triggered, "triggered"),
        (Status::Rejected, "rejected"),
        (Status::MarginCanceled, "marginCanceled"),
        (Status::PerpMaxPositionCanceled, "perpMaxPositionCanceled"),
        (Status::VaultWithdrawalCanceled, "vaultWithdrawalCanceled"),
        (Status::OpenInterestCapCanceled, "openInterestCapCanceled"),
        (Status::SelfTradeCanceled, "selfTradeCanceled"),
        (Status::ReduceOnlyCanceled, "reduceOnlyCanceled"),
        (Status::SiblingFilledCanceled, "siblingFilledCanceled"),
        (Status::DelistedCanceled, "delistedCanceled"),
        (Status::LiquidatedCanceled, "liquidatedCanceled"),
        (Status::OutcomeSettledCanceled, "outcomeSettledCanceled"),
        (Status::ScheduledCancel, "scheduledCancel"),
        (Status::InternalCancel, "internalCancel"),
        (Status::TickRejected, "tickRejected"),
        (Status::MinTradeNtlRejected, "minTradeNtlRejected"),
        (Status::PerpMarginRejected, "perpMarginRejected"),
        (Status::PerpMaxPositionRejected, "perpMaxPositionRejected"),
        (Status::ReduceOnlyRejected, "reduceOnlyRejected"),
        (Status::BadAloPxRejected, "badAloPxRejected"),
        (Status::IocCancelRejected, "iocCancelRejected"),
        (Status::BadTriggerPxRejected, "badTriggerPxRejected"),
        (
            Status::MarketOrderNoLiquidityRejected,
            "marketOrderNoLiquidityRejected",
        ),
        (
            Status::PositionIncreaseAtOpenInterestCapRejected,
            "positionIncreaseAtOpenInterestCapRejected",
        ),
        (
            Status::PositionFlipAtOpenInterestCapRejected,
            "positionFlipAtOpenInterestCapRejected",
        ),
        (
            Status::TooAggressiveAtOpenInterestCapRejected,
            "tooAggressiveAtOpenInterestCapRejected",
        ),
        (
            Status::OpenInterestIncreaseRejected,
            "openInterestIncreaseRejected",
        ),
        (
            Status::InsufficientSpotBalanceRejected,
            "insufficientSpotBalanceRejected",
        ),
        (Status::OracleRejected, "oracleRejected"),
        (Status::OutcomeSettledRejected, "outcomeSettledRejected"),
        (
            Status::Hip3CrossMarginReduceOnly,
            "hip3CrossMarginReduceOnly",
        ),
        (Status::Hip3CrossMarginDisabled, "hip3CrossMarginDisabled"),
        (Status::HaltedRejected, "haltedRejected"),
        (
            Status::TooManyOpenOrdersRejected,
            "tooManyOpenOrdersRejected",
        ),
        (Status::InvalidPriorityRejected, "invalidPriorityRejected"),
        (
            Status::PriorityAloReduceOnlyRejected,
            "priorityAloReduceOnlyRejected",
        ),
        (Status::InsufficientWeiCanceled, "insufficientWeiCanceled"),
    ];
    let (status, label) = values.into_iter().nth(n % 40).unwrap();
    let x = word(n);
    let k = height(n);
    let (tif, t) = match n % 6 {
        0 => (None, "null"),
        1 => (Some(DurationCode::Alo), r#""Alo""#),
        2 => (Some(DurationCode::Ioc), r#""Ioc""#),
        3 => (Some(DurationCode::Gtc), r#""Gtc""#),
        4 => (Some(DurationCode::FrontendMarket), r#""FrontendMarket""#),
        _ => (
            Some(DurationCode::LiquidationMarket),
            r#""LiquidationMarket""#,
        ),
    };
    let order = RecordedOrder {
        coin: coin(),
        side: Side::A,
        limit_px: Number(17.0),
        sz: Number(2.0),
        oid: Oid(k),
        timestamp: Height(27),
        trigger_condition: Label("Any".into()),
        is_trigger: false.into(),
        trigger_px: Number(0.0),
        children: Collection(vec![]),
        is_position_tpsl: false.into(),
        reduce_only: true.into(),
        order_type: Label("Limit".into()),
        orig_sz: Number(2.0),
        cloid: None,
        tif,
    };
    let a = quoted(x, 20);
    let hash = (n % 2 == 1).then(|| digest(x));
    let h = if hash.is_some() {
        quoted(x, 32)
    } else {
        "null".into()
    };
    let b = match n % 3 {
        0 => String::from("null"),
        1 => format!(r#"{{"b":{a},"f":12}}"#),
        _ => format!(r#"{{"b":{a},"f":12,"s":[{{"b":{a},"s":4}}]}}"#),
    };
    let builder = (n % 3 != 0).then(|| Builder {
        b: address(x),
        f: Word(12),
        s: Collection(if n % 3 == 2 {
            vec![Share {
                b: address(x),
                s: Word(4),
            }]
        } else {
            vec![]
        }),
    });
    let expected = format!(
        r#"{{"time":"{BLOCK}","user":{a},"hash":{h},"builder":{b},"status":"{label}","order":{{"coin":"{KEY}","side":"A","limitPx":"17.0","sz":"2.0","oid":{k},"timestamp":27,"triggerCondition":"Any","isTrigger":false,"triggerPx":"0.0","children":[],"isPositionTpsl":false,"reduceOnly":true,"orderType":"Limit","origSz":"2.0","tif":{t},"cloid":null}}}}"#
    );
    (
        OrderState {
            order,
            builder,
            time: when(BLOCK),
            user: address(x),
            hash,
            status,
        },
        expected,
    )
}

fn block(n: usize) -> (BlockEvent, String) {
    let x = word(n);
    let k = height(n);
    let mut data = [0; 22];
    data[..4].copy_from_slice(&[1 << 63, 5.0f64.to_bits(), k, 0.125f64.to_bits()]);
    let a = quoted(x, 20);
    let expected = format!(
        r#"{{"time":"{BLOCK}","hash":{},"inner":{{"LedgerUpdate":{{"users":[{a}],"delta":{{"type":"withdraw","usdc":"5.0","nonce":{k},"fee":"0.125"}}}}}}}}"#,
        quoted(x, 32)
    );
    let inner = LedgerUpdate {
        users: vec![address(x)],
        delta: DeltaImage(data),
    };
    (
        BlockEvent {
            time: when(BLOCK),
            hash: digest(x),
            inner,
        },
        expected,
    )
}

fn prices(n: usize) -> (Oracle, String) {
    let class = if n % 2 == 0 {
        UpdateClass::Normal
    } else {
        UpdateClass::Fallback
    };
    let label = if n % 2 == 0 { "Normal" } else { "Fallback" };
    let mark = || Prices::from([("Y".into(), Number(0.5))]);
    let prices = OraclePrices {
        coin_to_mark_px: mark(),
        coin_to_oracle_px: Prices::new(),
        coin_to_external_perp_px: Prices::new(),
    };
    let event = Oracle {
        mark_px_inputs: mark(),
        spot_px_inputs: Prices::new(),
        external_perp_px_inputs: Prices::new(),
        oracle_pxs: prices,
        update_class: class,
    };
    let expected = format!(
        r#"{{"update_class":"{label}","mark_px_inputs":[["Y","0.5"]],"spot_px_inputs":[],"external_perp_px_inputs":[],"oracle_pxs":{{"coin_to_mark_px":[["Y","0.5"]],"coin_to_oracle_px":[],"coin_to_external_perp_px":[]}}}}"#
    );
    (event, expected)
}

fn evm(n: usize) -> (EvmEvent, String) {
    let x = word(n);
    let k = height(n);
    let mut words = [0; 30];
    words[0] = 0x86;
    let event = EvmEvent {
        action: ActionImage(words),
        user: address(x),
        nonce: Word(k),
        evm_tx_hash: EvmHash([x; 32]),
    };
    let expected = format!(
        r#"{{"user":{},"nonce":{k},"evm_tx_hash":{},"action":{{"type":"noop"}}}}"#,
        quoted(x, 20),
        quoted(x, 32)
    );
    (event, expected)
}

fn group<T>(events: T, n: usize) -> Group<T> {
    Group {
        events,
        local_time: when(LOCAL),
        block_time: when(BLOCK),
        block_number: Height(height(n)),
    }
}
fn expected(events: &[String], n: usize) -> String {
    format!(
        r#"{{"local_time":"{LOCAL}","block_time":"{BLOCK}","block_number":{},"events":[{}]}}"#,
        height(n),
        events.join(",")
    )
}

fn family<T: Serialize, P: Serialize>(
    name: &str,
    stride: usize,
    make: fn(usize) -> (T, String),
    direct: fn(T) -> P,
    plain: fn(&mut Liner, &NaiveDateTime, &P),
    single: fn(&mut Liner, &NaiveDateTime, &Group<[T; 1]>),
    batch: fn(&mut Liner, &NaiveDateTime, &Group<Collection<T>>),
    routes: (
        fn(&mut Writer, NaiveDateTime, &P),
        fn(&mut Writer, NaiveDateTime, &Group<[T; 1]>),
        fn(&mut Writer, NaiveDateTime, &Group<Collection<T>>),
    ),
) {
    assert_eq!(size_of::<T>(), stride);
    assert_eq!(size_of::<P>(), stride);
    assert_eq!(size_of::<Group<[T; 1]>>(), stride + 32);
    assert_eq!(offset_of!(Group<[T; 1]>, block_number), stride);
    assert_eq!(offset_of!(Group<[T; 1]>, local_time), stride + 8);
    assert_eq!(offset_of!(Group<[T; 1]>, block_time), stride + 20);
    assert_eq!(size_of::<Group<Collection<T>>>(), 56);
    assert_eq!(offset_of!(Group<Collection<T>>, block_number), 24);
    let now = when(LOCAL).0;
    let file = format!("{name}.jsonl");
    let mut sink = Liner::new(file.clone());
    let mut lines = vec![];
    let mut writer = Writer {
        prefix: name.into(),
        rest: [0; 6],
        liner: Some(Liner::new(format!("{name}-unused"))),
        date: chrono::NaiveDate::MIN,
        last: when(BLOCK).0,
        hour: None,
        flushed: false,
    };
    let (direct_writer, single_writer, batch_writer) = routes;
    for i in 0..40 {
        let (first, line) = make(i);
        let direct_value = direct(first);
        assert_eq!(serde_json::to_string(&direct_value).unwrap(), line);
        plain(&mut sink, &now, &direct_value);
        direct_writer(&mut writer, now, &direct_value);
        let expected_one = expected(std::slice::from_ref(&line), i);
        lines.push(line);
        let one = group([make(i).0], i);
        let many = group(Collection(vec![make(i).0]), i);
        assert_eq!(serde_json::to_string(&one).unwrap(), expected_one);
        assert_eq!(serde_json::to_string(&many).unwrap(), expected_one);
        single(&mut sink, &now, &one);
        batch(&mut sink, &now, &many);
        single_writer(&mut writer, now, &one);
        batch_writer(&mut writer, now, &many);
        lines.extend([expected_one.clone(), expected_one]);
    }
    for n in [0, 2, 3, 7, 127, 128, 129, 257] {
        let (data, want): (Vec<_>, Vec<_>) =
            (0..n).map(|i| make(if i == 2 { 0 } else { i })).unzip();
        let value = group(Collection(data), n);
        batch(&mut sink, &now, &value);
        batch_writer(&mut writer, now, &value);
        lines.push(expected(&want, n));
    }
    drop(sink);
    assert_eq!(writer.last, now);
    assert_eq!(writer.date, now.date());
    drop(writer);
    let body = fs::read(file).unwrap();
    assert_eq!(body, fs::read(format!("{name}/2026-03-08")).unwrap());
    let target = lines.join("\n") + "\n";
    assert_eq!(body.len(), target.len(), "{name}");
    assert_eq!(
        body.iter().zip(target.as_bytes()).position(|(a, b)| a != b),
        None,
        "{name}"
    );
    assert_eq!(body.iter().filter(|&&b| b == b'\n').count(), 128);
    println!(
        "{name} stride {stride} lines {} bytes {}",
        lines.len(),
        body.len()
    );
}

pub fn lines() {
    retain();
    family(
        "node_trades",
        232,
        trade,
        std::convert::identity,
        trade_line,
        trade_single,
        trade_batch,
        (
            rolling::trade_line,
            rolling::trade_single,
            rolling::trade_batch,
        ),
    );
    family(
        "node_fills",
        320,
        execution,
        |(addr, ev)| (Direct(addr.0), ev),
        fill_line,
        fill_single,
        fill_batch,
        (
            rolling::fill_line,
            rolling::fill_single,
            rolling::fill_batch,
        ),
    );
    family(
        "node_raw_book_diffs",
        88,
        item,
        std::convert::identity,
        order_line,
        order_single,
        order_batch,
        (
            rolling::order_line,
            rolling::order_single,
            rolling::order_batch,
        ),
    );
    family(
        "node_twap_statuses",
        168,
        twap,
        std::convert::identity,
        twap_line,
        twap_single,
        twap_batch,
        (
            rolling::twap_line,
            rolling::twap_single,
            rolling::twap_batch,
        ),
    );
    family(
        "node_order_statuses",
        296,
        state,
        std::convert::identity,
        state_line,
        state_single,
        state_batch,
        (
            rolling::state_line,
            rolling::state_single,
            rolling::state_batch,
        ),
    );
    family(
        "misc_events",
        248,
        block,
        std::convert::identity,
        block_line,
        block_single,
        block_batch,
        (
            rolling::block_line,
            rolling::block_single,
            rolling::block_batch,
        ),
    );
    family(
        "hip3_oracle_updates",
        200,
        prices,
        std::convert::identity,
        oracle_line,
        oracle_single,
        oracle_batch,
        (
            rolling::oracle_line,
            rolling::oracle_single,
            rolling::oracle_batch,
        ),
    );
    family(
        "system_and_core_writer_actions",
        304,
        evm,
        std::convert::identity,
        evm_line,
        evm_single,
        evm_batch,
        (rolling::evm_line, rolling::evm_single, rolling::evm_batch),
    );
}

struct Short(Vec<u8>, usize);
impl Write for Short {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = b.len().min(self.1).min(7);
        if !b.is_empty() && n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.0.extend_from_slice(&b[..n]);
        self.1 -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn limits<T: Serialize>(v: &T, want: &str) -> usize {
    for i in 0..=want.len() {
        let mut sink = Short(Vec::new(), i);
        let result = serde_json::to_writer(&mut sink, v);
        if i == want.len() {
            result.unwrap();
        } else {
            assert!(result.unwrap_err().is_io());
        }
        assert_eq!(sink.0, &want.as_bytes()[..i]);
    }
    want.len() + 1
}
pub fn fills() {
    let mut total = 0;
    for i in 0..256 {
        let (v, line) = execution(i);
        assert_eq!(serde_json::to_string(&v).unwrap(), line);
        if i == 0 || i == 255 {
            total += limits(&v, &line);
            let want = expected(std::slice::from_ref(&line), i);
            total += limits(&group([v], i), &want);
        }
    }
    for n in 0..=3 {
        let (data, rows): (Vec<_>, Vec<_>) = (0..n).map(|i| execution(255 - i)).unzip();
        total += limits(&group(Collection(data), n), &expected(&rows, n));
    }
    println!("fill patterns 256 short output limits {total}");
}

pub fn errors() {
    let (mut a, _) = evm(0);
    a.action.0[0] = 0;
    assert!(serde_json::to_vec(&a)
        .unwrap_err()
        .to_string()
        .contains("unhandled action"));
    let (mut b, _) = block(0);
    b.inner.delta.0[0] = 0;
    let values = group(Collection(vec![block(1).0, b]), 0);
    assert!(serde_json::to_vec(&values)
        .unwrap_err()
        .to_string()
        .contains("unhandled ledger"));
}

pub fn rollover() {
    let prefix = "rotated";
    let mut writer = Writer {
        prefix: prefix.into(),
        rest: [0; 6],
        liner: None,
        date: chrono::NaiveDate::MIN,
        last: when(BLOCK).0,
        hour: Some(23),
        flushed: true,
    };
    let (value, line) = item(7);
    let t1 = when(BLOCK).0;
    let t2: NaiveDateTime = "2026-01-01T00:00:00".parse().unwrap();
    let t3: NaiveDateTime = "2026-01-01T01:00:00".parse().unwrap();
    rolling::order_line(&mut writer, t2, &value);
    assert_eq!(writer.last, t1);
    assert!(!std::path::Path::new(prefix).exists());
    writer.liner = Some(Liner::new("before".to_owned()));
    for time in [t1, t1, t2, t3] {
        rolling::order_line(&mut writer, time, &value);
    }
    assert_eq!(writer.last, t3);
    assert_eq!(writer.hour, Some(1));
    drop(writer);
    let one = line + "\n";
    for (key, n) in [
        ("2025-12-31/23", 2),
        ("2026-01-01/0", 1),
        ("2026-01-01/1", 1),
    ] {
        assert_eq!(
            fs::read_to_string(format!("{prefix}/hourly/{key}")).unwrap(),
            one.repeat(n)
        );
    }
}
