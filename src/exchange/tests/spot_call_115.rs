//! Spot order sequences replayed through the whole spot placement.
//!
//! The vectors hold the replies, fills, book and spot balances that the node
//! #115 machine code left after each call of 0x58fe4d0 (spot engine
//! 0x5905cf0), starting from an empty book. They come from
//! `research/work-items/RE-010-node115-spot-whole-call/spot_replay.py`.
//! Here `Exchange::place_spot_limit` runs the same operations and has to
//! print the same lines.
use exchange::{
    action_dispatch::accounts::AccountState,
    assets::{NoopOverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    placement::PlacementRequest,
    spot_fill::SpotFill,
    spot_fill_events::SpotExecutionEvent,
    spot_placement_events::SpotBookEvent,
    spot_status::SpotDescription,
    spot_orders::SpotOrder,
    spot_remainder::SpotExecutionContext,
    trading::{OrderContext, OrderError, PreparedType},
    Address,
};
use std::fmt::Write;

const VECTORS: &str = include_str!("data/spot_call_115.tsv");
/// RE-010-node115-spot-whole-call-fees: the same world with spot fee rates.
const FEE_VECTORS: &str = include_str!("data/spot_fees_call_115.tsv");
/// RE-010-node115-spot-whole-call-events: the base sequences plus the
/// records appended to the event vector, printed after the state lines.
const EVENT_VECTORS: &str = include_str!("data/spot_events_call_115.tsv");
/// RE-010-node115-spot-code9-writer: the same lines for sequences between
/// the exempt addresses P and Q (status code 9 for removed makers).
const EXEMPT_VECTORS: &str = include_str!("data/spot_code9_115.tsv");
const ASSET: SpotAsset = SpotAsset(0);
const EPOCH_DAY: u32 = 0xf6401a;

/// RE-010-node115-spot-code9-writer: two of the eight exempt addresses of
/// 0x421a520 (P and Q of RE-006 replay.py).
const EXEMPT: [(&str, &str); 2] = [
    ("P", "010461c14e146ac35fe42271bdc1134ee31c703a"),
    ("Q", "31ca8395cf837de08b24da3f660e77761dfb974b"),
];

fn user(name: &str) -> Address {
    if let Some((_, text)) = EXEMPT.iter().find(|(n, _)| *n == name) {
        let mut a = [0; 20];
        for (i, b) in a.iter_mut().enumerate() {
            *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
        }
        return a;
    }
    let at = "ABCDEF".find(name).expect("user");
    [[0x91, 0x23, 0x57, 0x42, 0x05, 0xe7][at]; 20]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").unwrap();
        out
    })
}

fn name(who: &Address) -> String {
    ["A", "B", "C", "D", "E", "F", "P", "Q"]
        .into_iter()
        .find(|n| user(n) == *who)
        .map_or_else(|| hex(who), str::to_owned)
}

fn client(id: Option<[u8; 16]>) -> String {
    id.map_or("-".into(), |v| hex(&v))
}

fn fill(f: &SpotFill) -> String {
    let side = |k: usize| {
        let p = &f.sides[k];
        format!(
            "{} {} {} {} {}",
            name(&p.user),
            p.oid,
            client(p.client_id),
            p.before[0],
            p.before[1]
        )
    };
    let time = f.time.words().map(|w| w.to_string()).join("/");
    format!(
        "fill {} {} {} {} {} {time} {}",
        side(0),
        side(1),
        f.price,
        f.placement.lots,
        f.placement.notional,
        u8::from(f.placement.second_side)
    )
}

struct Replay {
    ex: Exchange,
    context: OrderContext,
    accounts: AccountState,
    events: bool,
}

fn text(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "-".into()
    } else {
        hex(bytes)
    }
}

/// The description words in the order of RE-010-node115-exchange-spot-description.
fn describe(d: &SpotDescription, out: &mut String) {
    write!(
        out,
        " {} {} {} {} {} {} {} 0 {} {} 0 {} {} {} {} {} {}",
        text(d.symbol.as_bytes()),
        text(d.kind.trigger_label().as_bytes()),
        text(d.kind.name().as_bytes()),
        d.price.to_bits(),
        d.remaining.to_bits(),
        d.oid,
        d.timestamp,
        d.original.to_bits(),
        d.side.as_u8(),
        u8::from(d.unspecified),
        u8::from(d.reduce_only),
        u8::from(d.client_id.is_some()),
        client(d.client_id),
        d.tif.tag(),
        d.children.len()
    )
    .unwrap();
    for child in &d.children {
        describe(child, out);
    }
}

fn event(e: &SpotExecutionEvent, fills: &[SpotFill]) -> String {
    use SpotBookEvent::{EmptyCollection, Level, Status, StatusEnd};
    use SpotExecutionEvent::{Book, Collection, Participant, Trade};
    let oids = |i: usize| format!("{} {}", fills[i].sides[0].oid, fills[i].sides[1].oid);
    match e {
        Book(Level(r)) => {
            let bytes: String = r
                .prefix
                .iter()
                .map(|b| b.map_or("..".to_owned(), |b| format!("{b:02x}")))
                .collect();
            format!("event 2 {bytes}")
        }
        Book(Status(s)) => {
            let time = hex(&s.time.words().map(u32::to_le_bytes).concat());
            // The target's two status layouts are not distinguished here.
            let mut out = format!("event 3 {} {time} {}", s.code, name(&s.user));
            describe(&s.order, &mut out);
            out
        }
        Book(StatusEnd) => "event 3 end".into(),
        Book(EmptyCollection(asset)) => format!("event 10 {} 0", asset.0),
        Trade { fill, flags } => {
            format!("event 6 {} {} {}", oids(*fill), u8::from(flags[0]), u8::from(flags[1]))
        }
        Participant { fill, side, price } => {
            format!("event 8 {} {price} {}", oids(*fill), side.as_u8())
        }
        Collection { asset, removals } => {
            let mut out = format!("event 10 {} {}", asset.0, removals.len());
            for (who, ids) in removals {
                write!(out, " {} {}", name(who), ids.len()).unwrap();
                for id in ids {
                    write!(out, " {id}").unwrap();
                }
            }
            out
        }
    }
}

/// Equal lines, except that a `.` in a Rust line (a level-change byte the
/// reconstruction leaves undetermined) matches any target character.
fn same(rust: &[String], target: &[&str]) -> bool {
    rust.len() == target.len()
        && rust.iter().zip(target).all(|(r, t)| {
            r.len() == t.len() && r.bytes().zip(t.bytes()).all(|(a, b)| a == b'.' || a == b)
        })
}

impl Replay {
    /// `scenario name users funds [X=quote,base ...]`
    fn new(users: &str, funds: u64, extra: &[&str]) -> Self {
        let mut ex = Exchange::new();
        ex.spot_meta.tokens = [(8, 8), (2, 8)]
            .map(|(sz_decimals, wei_decimals)| SpotTokenMeta {
                sz_decimals,
                wei_decimals,
            })
            .into();
        ex.spot_meta.universe = vec![SpotPairMeta {
            base: Token(1),
            quote: Token(0),
        }];
        ex.spot_orders.quote_halted.insert(Token(0), false);
        ex.next_order_id = 100;
        let mut accounts = AccountState::default();
        for c in users.chars() {
            let who = user(&c.to_string());
            let (quote, base) = extra
                .iter()
                .find_map(|e| {
                    let (k, v) = e.split_once('=')?;
                    let (q, b) = v.split_once(',')?;
                    (k == c.to_string()).then(|| (q.parse().unwrap(), b.parse().unwrap()))
                })
                .unwrap_or((funds, funds));
            let rows = accounts.rewards.spot.user_states.entry(who).or_default();
            rows.entry(0).or_default().total = quote;
            rows.entry(1).or_default().total = base;
        }
        // `rates=taker,maker,reduced`: the fee tracker words +0x78/+0x80
        // (the perpetual pair at +0x68 is the world's fixed 0.00045/0.00015)
        // and whether the base token is also in the quote table +0x378.
        if let Some(v) = extra.iter().find_map(|e| e.strip_prefix("rates=")) {
            let f: Vec<&str> = v.split(',').collect();
            let bits = |s: &str| f64::from_bits(u64::from_str_radix(s, 16).unwrap());
            accounts.sub_accounts.default_rates = [0.00045, 0.00015, bits(f[0]), bits(f[1])];
            if f[2] == "1" {
                ex.spot_orders.quote_halted.insert(Token(1), false);
            }
        }
        let now = ExchangeTime::from_words([EPOCH_DAY, 25, 0]).unwrap();
        let mut replay = Self {
            ex,
            context: OrderContext {
                user: [0; 20],
                markets: Default::default(),
                band: 0.25,
                account_mode: 0,
                now,
                activation_time: now,
                counter: 5001,
                activation_counter: 5001,
                base_counter: 1,
            },
            accounts,
            events: extra.contains(&"events"),
        };
        replay.set_clock(now);
        replay
    }

    fn set_clock(&mut self, now: ExchangeTime) {
        self.context.now = now;
        self.ex.block_time_ms = now.unix_millis();
    }

    fn transact(&mut self, op: &str) -> Vec<String> {
        let f: Vec<&str> = op.split_whitespace().collect();
        let int = |i: usize| f[i].parse::<u64>().unwrap();
        if f[0] == "clock" {
            let words = [EPOCH_DAY, int(1) as u32, int(2) as u32];
            self.set_clock(ExchangeTime::from_words(words).unwrap());
            return vec![];
        }
        let who = user(f[1]);
        let order = SpotOrder {
            asset: ASSET,
            side: Side::from_raw_byte(int(2) as u8),
            price: int(3),
            lots: int(4),
            reduce_only: false,
            order_type: PreparedType::Limit(int(5) as u8),
            client_id: (f[6] != "-").then(|| {
                std::array::from_fn(|i| u8::from_str_radix(&f[6][2 * i..2 * i + 2], 16).unwrap())
            }),
        };
        self.context.user = who;
        let builders = Default::default();
        let placed = self
            .ex
            .place_spot_limit(
                &PlacementRequest {
                    index: 0,
                    user: who,
                    order: &order,
                    builder: None,
                    bid: 0,
                },
                &self.context,
                SpotExecutionContext {
                    accounts: &mut self.accounts,
                    mode: 0,
                    maker_builders: &builders,
                },
                false,
                &mut NoopOverflowSink,
            )
            .expect("placement");
        let events: Vec<String> = if self.events {
            placed.events.iter().map(|e| event(e, &placed.fills)).collect()
        } else {
            vec![]
        };
        let mut out = match placed.reply {
            Ok(reply) => vec![format!(
                "reply ok {} {}",
                reply.oid,
                u8::from(reply.check_resting_priority)
            )],
            Err(OrderError::Market { reason, .. }) => {
                vec![format!("reply reason {}", reason & !(1 << 63))]
            }
            Err(OrderError::PostOnlyCross {
                bid_bits, ask_bits, ..
            }) => vec![format!("reply reason 6 {bid_bits:016x} {ask_bits:016x}")],
            Err(OrderError::MinimumNotional {
                quote, limit_bits, ..
            }) => {
                assert_eq!(quote, Token(0));
                vec![format!("reply minimum USDC {limit_bits:016x}")]
            }
            Err(other) => vec![format!("reply other {other:?}")],
        };
        out.extend(placed.fills.iter().map(fill));
        out.extend(self.state());
        out.extend(events);
        out
    }

    fn state(&self) -> Vec<String> {
        let mut out = vec![];
        let next = self.ex.next_order_id;
        match self.ex.spot_orders.books.get(&ASSET) {
            None => out.push(format!("book {next} 0 0")),
            Some(book) => {
                let last = book.last_trade_px().map_or(0, |p| p.0);
                out.push(format!("book {next} {last} {}", book.total_sz().0));
                let rows: Vec<_> = book.open_orders().into_iter().cloned().collect();
                for side in [Side::Bid, Side::Ask] {
                    for level in book.l2_levels(side, usize::MAX) {
                        let mut line = format!(
                            "level {} {} {} {}",
                            side.as_u8(),
                            level.px.0,
                            level.sz.0,
                            level.n_orders
                        );
                        for r in rows.iter().filter(|r| (r.side, r.limit_px) == (side, level.px)) {
                            let (tif, unspecified) = book.order_terms(r.oid).unwrap();
                            write!(
                                line,
                                " {},{},{},{},{},-,{},{},{},{},{}",
                                r.oid,
                                name(&r.user),
                                r.sz.0,
                                r.orig_sz.0,
                                u8::from(r.reduce_only),
                                tif as u8,
                                u8::from(unspecified),
                                r.timestamp,
                                client(r.cloid),
                                book.order_priority(r.oid).unwrap_or(0),
                            )
                            .unwrap();
                        }
                        out.push(line);
                    }
                }
                let mut clients: Vec<_> = rows
                    .iter()
                    .filter_map(|r| r.cloid.map(|c| (r.user, c)))
                    .filter_map(|(who, c)| book.get_order_by_cloid(&who, c).map(|o| (who, c, o.oid)))
                    .collect();
                clients.sort();
                clients.dedup();
                for (who, c, oid) in clients {
                    out.push(format!("client {} {} {oid}", name(&who), hex(&c)));
                }
            }
        }
        for (who, count) in &self.ex.open_orders.counts {
            if *count != 0 {
                out.push(format!("orders {} {count}", name(who)));
            }
        }
        for (who, rows) in &self.accounts.rewards.spot.user_states {
            for (token, b) in rows {
                out.push(format!(
                    "balance {} {token} {} {} {}",
                    name(who),
                    b.total,
                    b.hold,
                    b.entry_ntl
                ));
            }
        }
        out
    }
}

fn differences(vectors: &str) -> (usize, Vec<String>) {
    let mut replay: Option<Replay> = None;
    let mut scenario = "";
    let mut operations = 0;
    let mut failed = vec![];
    let mut lines = vectors.lines().peekable();
    while let Some(line) = lines.next() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f[0] {
            "scenario" => {
                replay = Some(Replay::new(f[2], f[3].parse().unwrap(), &f[4..]));
                scenario = f[1];
                continue;
            }
            ">" => {}
            other => panic!("unexpected line {other}"),
        }
        let mut target = vec![];
        while let Some(row) = lines.next_if(|l| !l.starts_with('>') && !l.starts_with("scenario")) {
            target.push(row);
        }
        let rust = replay.as_mut().unwrap().transact(&line[2..]);
        operations += 1;
        if !same(&rust, &target) {
            let mut text = format!("{scenario}: {}", &line[2..]);
            for row in target.iter().filter(|r| !rust.iter().any(|v| v == *r)) {
                write!(text, "\n  target {row}").unwrap();
            }
            for row in rust.iter().filter(|r| !target.contains(&r.as_str())) {
                write!(text, "\n  rust   {row}").unwrap();
            }
            if !text.contains('\n') {
                write!(text, "\n  order of lines\n  {target:#?}\n  {rust:#?}").unwrap();
            }
            failed.push(text);
        }
    }
    (operations, failed)
}

#[test]
fn place_spot_limit_prints_the_target_lines() {
    let (operations, failed) = differences(VECTORS);
    assert!(operations > 100, "{operations}");
    assert!(failed.is_empty(), "{} of {operations} differ:\n{}", failed.len(), failed.join("\n"));
}

#[test]
fn place_spot_limit_charges_the_target_fees() {
    let (operations, failed) = differences(FEE_VECTORS);
    assert!(operations > 100, "{operations}");
    assert!(failed.is_empty(), "{} of {operations} differ:\n{}", failed.len(), failed.join("\n"));
}

#[test]
fn edited_fee_vectors_are_detected() {
    // The maker and the taker fee of maker_partial+ordinary, and the
    // reduced class rejection.
    let edits = [
        ("balance B 0 1000999300000 0 0", "1000999300000", "1000999300001"),
        ("balance A 1 1019992000000 0 0", "1019992000000", "1020000000000"),
        ("reply reason 19", "reason 19", "reason 18"),
    ];
    for (line, from, to) in edits {
        let row = FEE_VECTORS.lines().position(|l| l.starts_with(line)).expect(line);
        let edited: Vec<String> = FEE_VECTORS
            .lines()
            .enumerate()
            .map(|(i, l)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() })
            .collect();
        let (_, failed) = differences(&(edited.join("\n") + "\n"));
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
}

#[test]
fn place_spot_limit_appends_the_target_events() {
    let (operations, failed) = differences(EVENT_VECTORS);
    assert!(operations > 100, "{operations}");
    assert!(failed.is_empty(), "{} of {operations} differ:\n{}", failed.len(), failed.join("\n"));
}

#[test]
fn edited_event_vectors_are_detected() {
    // A status code (9 is a removed resting order), the first byte of a
    // level record and the price of a participant record.
    let edits = [
        ("event 3 9 ", "event 3 9 ", "event 3 1 "),
        ("event 2 02", "event 2 02", "event 2 03"),
        ("event 8 100 101 50000 0", " 50000 ", " 50001 "),
    ];
    for (line, from, to) in edits {
        let row = EVENT_VECTORS.lines().position(|l| l.starts_with(line)).expect(line);
        let edited: Vec<String> = EVENT_VECTORS
            .lines()
            .enumerate()
            .map(|(i, l)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() })
            .collect();
        let (_, failed) = differences(&(edited.join("\n") + "\n"));
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
}

#[test]
fn edited_spot_vectors_are_detected() {
    let edits: [(&str, &str, &str); 8] = [
        // Fill lots, a participant's earlier total and the taker side.
        ("fill A 100 - 1000000000000 1000000000000 B 101", " 20000 1000000000 ", " 20001 1000000000 "),
        ("fill A 100 - 1000000000000 1000000000000 B 101", "B 101 - 1000000000000", "B 101 - 1000000000001"),
        ("fill A 100 - 1000000000000 1000000000000 B 101", "/25/0 1", "/25/0 0"),
        // A balance, the resting size, the open-order count and a client entry.
        ("balance A 1 1020000000000 0 0", "1020000000000", "1020000000001"),
        ("level 0 50000 20000 1 100,A,20000,40000", "100,A,20000", "100,A,20001"),
        ("orders B 1", "B 1", "B 2"),
        ("client A 07070707070707070707070707070701 100", " 100", " 101"),
        ("reply reason 8", "reason 8", "reason 18"),
    ];
    for (line, from, to) in edits {
        let row = VECTORS.lines().position(|l| l.starts_with(line)).expect(line);
        let edited: Vec<String> = VECTORS
            .lines()
            .enumerate()
            .map(|(i, l)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() })
            .collect();
        assert_ne!(edited[row], VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = differences(&(edited.join("\n") + "\n"));
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
}

#[test]
fn exempt_pairs_remove_the_maker_with_code_9() {
    let (operations, failed) = differences(EXEMPT_VECTORS);
    assert_eq!(operations, 13);
    assert!(failed.is_empty(), "{} of {operations} differ:\n{}", failed.len(), failed.join("\n"));
    // Each status line with code 9 changed to code 1 fails one operation.
    let nines = EXEMPT_VECTORS.lines().filter(|l| l.starts_with("event 3 9 ")).count();
    assert!(nines >= 3, "{nines}");
    let edited = EXEMPT_VECTORS.replacen("\nevent 3 9 ", "\nevent 3 1 ", 1);
    assert_eq!(differences(&edited).1.len(), 1);
}
