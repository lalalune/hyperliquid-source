//! Spot `modify` sequences replayed through the whole operation.
//!
//! The vectors hold the replies, book, open-order counts and spot balances
//! that the node #115 machine code left after each call of the spot arm of
//! 0x555d440 (and of the spot placement 0x58fe4d0 for `place`), starting
//! from an empty book. They come from
//! `research/work-items/RE-006-i3915-spot-modify-whole-call/verify.py`.
//! Here `Exchange::modify_spot_limit` and `Exchange::place_spot_limit` run
//! the same operations and have to print the same lines.
use exchange::{
    action_dispatch::accounts::AccountState,
    assets::{NoopOverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    perp_modify::ModifyTarget,
    placement::PlacementRequest,
    spot_fill::SpotFill,
    spot_modify::SpotModifyError,
    spot_orders::SpotOrder,
    spot_remainder::SpotExecutionContext,
    trading::{OrderContext, OrderError, PreparedType},
    Address,
};
use std::fmt::Write;

const VECTORS: &str = include_str!("data/spot_modify_call_115.tsv");
/// Clearinghouse +0x510 for base token 1 (`MAX_SUPPLY` of the replay).
const MAX_SUPPLY: u64 = 200_000_000_000;
/// External asset of pair 0 (`0x46aac00`).
const SPOT_ASSET: u32 = 10_000;
const ASSET: SpotAsset = SpotAsset(0);
const EPOCH_DAY: u32 = 0xf6401a;

fn user(name: &str) -> Address {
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
    ["A", "B", "C", "D", "E", "F"]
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
        accounts
            .rewards
            .spot
            .token_to_max_supply
            .insert(1, MAX_SUPPLY);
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
        if f[0] == "modify" {
            return self.modify(&f);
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
        out
    }

    /// `modify user oid|c:client side price lots tif client always`
    fn modify(&mut self, f: &[&str]) -> Vec<String> {
        let who = user(f[1]);
        let int = |i: usize| f[i].parse::<u64>().unwrap();
        let cloid = |s: &str| -> [u8; 16] {
            std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        };
        let target = match f[2].strip_prefix("c:") {
            Some(c) => ModifyTarget::Client(cloid(c)),
            None => ModifyTarget::Oid(int(2)),
        };
        // The 56-byte order lane of the replay: TIF byte 0, kind +9 = 2,
        // price and size words in units of 10^-8, asset +32, client ID +36,
        // is-buy +53.
        let mut row = [0u8; 56];
        row[0] = int(6) as u8;
        row[9] = 2;
        row[16..24].copy_from_slice(&(int(4) * 100).to_le_bytes());
        row[24..32].copy_from_slice(&(int(5) * 1_000_000).to_le_bytes());
        row[32..36].copy_from_slice(&SPOT_ASSET.to_le_bytes());
        if f[7] != "-" {
            row[36] = 1;
            row[37..53].copy_from_slice(&cloid(f[7]));
        }
        row[53] = u8::from(int(3) == 0);
        self.context.user = who;
        let result = self.ex.modify_spot_limit(
            target,
            &row,
            f[8] == "1",
            &self.context,
            &mut self.accounts,
            &mut NoopOverflowSink,
        );
        let mut head = match &result {
            Ok(_) => "reply modify 0x1a2".to_owned(),
            Err(e) => format!("reply modify {:#x}", e.status().expect("status word")),
        };
        match result {
            Ok(_) | Err(SpotModifyError::NotFound | SpotModifyError::NotAllowed) => {}
            Err(SpotModifyError::Order(OrderError::Band { percent_bits })) => {
                write!(head, " {percent_bits:016x}").unwrap()
            }
            Err(SpotModifyError::Order(OrderError::Market { external, reason })) => {
                write!(head, " {external} {}", reason & !(1 << 63)).unwrap()
            }
            Err(SpotModifyError::Order(_)) => {}
            Err(SpotModifyError::NotPlaced(OrderError::Market { reason, .. })) => {
                write!(head, " reason {}", reason & !(1 << 63)).unwrap()
            }
            Err(SpotModifyError::NotPlaced(OrderError::PostOnlyCross {
                bid_bits,
                ask_bits,
                ..
            })) => write!(head, " reason 6 {bid_bits:016x} {ask_bits:016x}").unwrap(),
            Err(SpotModifyError::NotPlaced(OrderError::MinimumNotional {
                quote,
                limit_bits,
                ..
            })) => {
                assert_eq!(quote, Token(0));
                write!(head, " minimum USDC {limit_bits:016x}").unwrap()
            }
            Err(other) => write!(head, " other {other:?}").unwrap(),
        }
        let mut out = vec![head];
        out.extend(self.state());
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
                        for r in rows
                            .iter()
                            .filter(|r| (r.side, r.limit_px) == (side, level.px))
                        {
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
                    .filter_map(|(who, c)| {
                        book.get_order_by_cloid(&who, c).map(|o| (who, c, o.oid))
                    })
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
        if rust != target {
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
fn modify_spot_limit_prints_the_target_lines() {
    let (operations, failed) = differences(VECTORS);
    assert!(operations > 100, "{operations}");
    assert!(
        failed.is_empty(),
        "{} of {operations} differ:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

#[test]
fn edited_spot_modify_vectors_are_detected() {
    let edits: [(&str, &str, &str); 6] = [
        // An entry notional written by the settled journal.
        (
            "balance A 1 1040000000000 0 53040000000",
            " 53040000000",
            " 53040000001",
        ),
        // The TIF of a replaced GTC order (0 = ALO).
        (
            "level 0 49500 30000 1 103,A,30000,30000,0,-,0,",
            "0,-,0,0",
            "0,-,2,0",
        ),
        // Lookup miss, placement reason, minimum notional and band payloads.
        ("reply modify 0x3b", "0x3b", "0x3c"),
        ("reply modify 0x3d reason 6", "reason 6", "reason 8"),
        (
            "reply modify 0x3d minimum USDC",
            "4024000000000000",
            "4024000000000001",
        ),
        ("reply modify 0x63 4039000000000000", "4039", "4038"),
    ];
    for (line, from, to) in edits {
        let row = VECTORS
            .lines()
            .position(|l| l.starts_with(line))
            .expect(line);
        let edited: Vec<String> = VECTORS
            .lines()
            .enumerate()
            .map(|(i, l)| {
                if i == row {
                    l.replacen(from, to, 1)
                } else {
                    l.to_owned()
                }
            })
            .collect();
        assert_ne!(edited[row], VECTORS.lines().nth(row).unwrap(), "{line}");
        let (_, failed) = differences(&(edited.join("\n") + "\n"));
        assert_eq!(failed.len(), 1, "{line}: {failed:?}");
    }
}
