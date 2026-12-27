// Local calls for the standalone fixture executable. No captured code is linked.
// Each header is projected from the active field's actual Rust offset. The
// projection skips padding and inactive payloads and never reads raw structs.
use std::cell::RefCell;
use std::fmt::Write;
use std::mem::offset_of;
const USER: User = [0x6d; 20];

thread_local! {static SENT:RefCell<Option<Action>>=const {RefCell::new(None)};}
fn raw_error(layout: std::alloc::Layout) -> ! {
    std::alloc::handle_alloc_error(layout)
}

fn account_lookup(s: &State, u: User) -> &Account {
    assert_eq!(u, USER);
    const fn row(class: Class) -> Account {
        Account {
            head: [0; 15],
            class,
        }
    }
    static ACCOUNTS: [Account; 5] = [
        row(Class::A),
        row(Class::B),
        row(Class::C),
        row(Class::D),
        row(Class::E),
    ];
    &ACCOUNTS[s.head[0] as usize]
}

fn handle_deploy(s: &mut State, u: &User, v: Action) -> Reply {
    assert_eq!(*u, USER);
    assert_eq!(u.as_ptr() as usize, s.head[1] as usize);
    assert_eq!(s.head[2], 0);
    s.head[2] += 1;
    SENT.with(|x| assert!(x.replace(Some(v)).is_none()));
    if s.head[3] == 0 {
        Ok(Resp::Done)
    } else {
        Err(Error::Last)
    }
}

fn sample(i: usize, n: usize) -> String {
    let mut text = String::with_capacity(n + 19);
    text.extend(std::iter::repeat_n((b'A' + i as u8) as char, n));
    text
}
fn rows<T>(n: usize, f: impl Fn(usize) -> T) -> Vec<T> {
    let mut out = Vec::with_capacity(n + 7);
    out.extend((0..n).map(f));
    out
}

fn make(tag: u8, sub: u8, k: usize) -> Action {
    use Action::*;
    let n = [0, 1, 3, 101][k];
    let txt = |i| Text(sample(i, n));
    let tree = k % 2 == 1;
    let prices = |b| {
        Record(Input(if b {
            Map::Tree(BTreeMap::new())
        } else {
            Map::Ring(VecDeque::new())
        }))
    };
    let gas = if k % 2 == 0 {
        None
    } else {
        Some(u64::MAX - k as u64)
    };
    let updater = (k % 2 == 1).then_some([0x5b; 20]);
    let schema = (k != 0).then(|| Schema {
        full_name: Record(Input(sample(4, n))),
        collateral_token: Input(0x1002030405060708),
        oracle_updater: updater,
        is_star: k >= 2,
    });
    macro_rules! reg {
        ($mode:expr) => {
            Register {
                coin: txt(1),
                sz_decimals: 7,
                oracle_px: Price(sample(2, n)),
                margin_table_id: 0x12345678,
                mode: $mode,
            }
        };
    }
    macro_rules! empty {
        () => {
            if tree {
                Map::Tree(BTreeMap::new())
            } else {
                Map::Ring(VecDeque::new())
            }
        };
    }
    let dex = txt(0);
    match tag {
        0 => RegisterAsset {
            max_gas: gas,
            asset_request: reg!(tree),
            dex,
            schema,
        },
        1 => RegisterAsset2 {
            max_gas: gas,
            asset_request: reg!(if tree {
                MarginMode::StrictIsolated
            } else {
                MarginMode::NoCross
            }),
            dex,
            schema,
        },
        2 => SetOracle {
            dex,
            oracle_pxs: prices(tree),
            mark_pxs: Record(Input(rows(n.min(3), |i| prices(i % 2 == 0)))),
            external_perp_pxs: prices(!tree),
        },
        3 => HaltTrading {
            coin: txt(2),
            is_halted: tree,
        },
        4 => InsertMarginTable {
            dex,
            margin_table: (
                txt(1),
                Tiers(rows(n, |i| Tier {
                    lower: u64::MAX - (i as u64) * 3,
                    leverage: i as u8 + 1,
                })),
            ),
        },
        5 => SetFeeRecipient {
            dex,
            fee_recipient: [0x54; 20],
        },
        6 => SetMarginTableIds(empty!()),
        7 => SetOpenInterestCaps(empty!()),
        8 => SetFundingMultipliers(prices(tree)),
        9 => SetFundingInterestRates(prices(tree)),
        10 => SetFundingClamps(prices(tree)),
        11 => SetSubDeployers {
            dex,
            sub_deployers: Rows(rows(n, |i| Sub {
                meta: (
                    i % 2 == 0,
                    if i % 2 == 0 {
                        Delegate::SetOracle
                    } else {
                        Delegate::RegisterAsset
                    },
                ),
                addr: [0x20 + i as u8; 20],
            })),
        },
        12 => SetMarginModes(empty!()),
        13 => SetDeployerFees(empty!()),
        14 => DisableDex(dex),
        15 => SetPerpAnnotation {
            coin: txt(1),
            category: txt(2),
            description: txt(3),
            display_name: Input(tree.then(|| sample(4, n))),
            keywords: List(rows(n.min(3), |i| sample(5 + i, n + i))),
        },
        16 => MigrateDexQuoteToken {
            dex,
            new_dex: txt(1),
            schema: Schema {
                full_name: Record(Input(FullName(sample(4, n)))),
                collateral_token: Input(0x8877665544332211),
                oracle_updater: updater,
                is_star: k >= 2,
            },
        },
        17 => {
            let operation = if sub == 7 {
                crate::Star::SetOracle {
                    oracle_pxs: prices(tree),
                }
            } else {
                crate::Star::Proxy(
                    [0x67; 20],
                    match sub {
                        0 => Proxy::ModifyApproval(tree),
                        1 => Proxy::ModifyBackstopLiquidatorApproval(tree),
                        2 => Proxy::SetReduceOnly(tree),
                        3 => Proxy::Cancel(CancelAction {
                            cancels: rows(n, |i| Cancel {
                                a: 0x100 + i as u32,
                                o: u64::MAX - i as u64,
                            }),
                            f: tree,
                        }),
                        4 => Proxy::CancelAll {
                            assets: (k != 1).then(|| rows(n, |i| 0x10203040 + i as u32)),
                        },
                        5 => Proxy::Order(OrderAction {
                            orders: rows(n, |i| Order {
                                prefix: [i as u64, 0x8877665544332211],
                                words: (1, 2, 3, u32::MAX),
                                index: i as u32,
                                block: ([i as u8; 16], 0x7e),
                                tail: (0, 255),
                            }),
                            grouping: Grouping::Rate(0x73958223),
                            builder: (k != 2).then(|| Builder {
                                b: [0x33; 20],
                                f: 0x123456789,
                                s: rows(n.min(3), |i| SubBuilder {
                                    b: [0x88 + i as u8; 20],
                                    s: i as u64,
                                }),
                            }),
                        }),
                        6 => Proxy::SendAsset {
                            destination: [0xad; 20],
                            amount: Input(sample(3, n)),
                        },
                        _ => unreachable!(),
                    },
                )
            };
            Star { dex, operation }
        }
        _ => unreachable!(),
    }
}

fn hex(data: &[u8]) -> String {
    let mut text = String::with_capacity(data.len() * 2);
    for b in data {
        write!(&mut text, "{b:02x}").unwrap();
    }
    text
}

struct Image {
    base: usize,
    fields: Vec<String>,
    allocations: Vec<usize>,
}
impl Image {
    fn at<T>(&self, v: &T) -> usize {
        let off = v as *const T as usize - self.base;
        assert!(off + size_of::<T>() <= size_of::<Action>());
        off
    }
    fn put(&mut self, kind: char, offset: usize, text: String) {
        self.fields.push(format!("{kind}{offset}={text}"));
    }
    fn scalar<T>(&mut self, v: &T, data: &[u8]) {
        self.put('b', self.at(v), hex(data))
    }
    fn sentinel(&mut self, off: usize, n: u64) {
        self.put('b', off, hex(&((1u64 << 63) + n).to_le_bytes()))
    }
    fn text(&mut self, v: &String) {
        self.put('s', self.at(v), hex(v.as_bytes()));
        if !v.is_empty() {
            self.allocations.push(v.as_ptr() as usize);
        }
    }
    fn map<T>(&mut self, m: &Map<String, T>) {
        let kind = match m {
            Map::Ring(x) => {
                assert!(x.is_empty());
                "r"
            }
            Map::Tree(x) => {
                assert!(x.is_empty());
                "t"
            }
        };
        self.put('m', self.at(m), kind.into());
    }
    fn vec<T>(&mut self, v: &Vec<T>, used: usize, f: impl Fn(&T) -> Vec<u8>) {
        let mut bytes = Vec::new();
        for row in v {
            let b = f(row);
            assert_eq!(b.len(), used);
            bytes.extend(b);
        }
        self.put(
            'v',
            self.at(v),
            format!(
                "{}.{}.{}.{}",
                size_of::<T>(),
                std::mem::align_of::<T>(),
                used,
                hex(&bytes)
            ),
        );
        if !v.is_empty() {
            self.allocations.push(v.as_ptr() as usize);
        }
    }
    fn schema<T>(&mut self, s: &Schema<T>, name: &String) {
        self.text(name);
        self.scalar(&s.collateral_token.0, &s.collateral_token.0.to_le_bytes());
        self.scalar(&s.oracle_updater, &[s.oracle_updater.is_some() as u8]);
        if let Some(u) = &s.oracle_updater {
            self.scalar(u, u);
        }
        self.scalar(&s.is_star, &[s.is_star as u8]);
    }
    fn register<M>(
        &mut self,
        g: &Option<u64>,
        a: &Register<M>,
        mode: u8,
        dex: &Text,
        s: &Option<Schema<String>>,
    ) {
        self.scalar(g, &u64::from(g.is_some()).to_le_bytes());
        if let Some(v) = g {
            self.scalar(v, &v.to_le_bytes());
        }
        self.text(&a.coin.0);
        self.scalar(&a.sz_decimals, &[a.sz_decimals]);
        self.text(&a.oracle_px.0);
        self.scalar(&a.margin_table_id, &a.margin_table_id.to_le_bytes());
        self.scalar(&a.mode, &[mode]);
        self.text(&dex.0);
        if let Some(v) = s {
            self.schema(v, &v.full_name.0 .0);
        } else {
            self.sentinel(self.at(s), 0);
        }
    }
    fn star(&mut self, s: &Star) {
        let off = self.at(s);
        let Star::Proxy(u, op) = s else {
            if let Star::SetOracle { oracle_pxs } = s {
                self.sentinel(off, 7);
                self.map(&oracle_pxs.0 .0);
            }
            return;
        };
        self.scalar(u, u);
        let tag = match op {
            Proxy::ModifyApproval(b) => {
                self.scalar(b, &[*b as u8]);
                0
            }
            Proxy::ModifyBackstopLiquidatorApproval(b) => {
                self.scalar(b, &[*b as u8]);
                1
            }
            Proxy::SetReduceOnly(b) => {
                self.scalar(b, &[*b as u8]);
                2
            }
            Proxy::Cancel(c) => {
                assert_eq!(offset_of!(Cancel, o), 0);
                assert_eq!(offset_of!(Cancel, a), 8);
                self.vec(&c.cancels, 12, |r| {
                    [r.o.to_le_bytes().as_slice(), r.a.to_le_bytes().as_slice()].concat()
                });
                self.scalar(&c.f, &[c.f as u8]);
                3
            }
            Proxy::CancelAll { assets } => {
                if let Some(v) = assets {
                    self.vec(v, 4, |z| z.to_le_bytes().to_vec());
                } else {
                    self.sentinel(self.at(assets), 0);
                }
                4
            }
            Proxy::Order(order) => {
                self.vec(&order.orders, 55, |r| {
                    let mut b = Vec::new();
                    for v in r.prefix {
                        b.extend(v.to_le_bytes());
                    }
                    for v in [r.words.0, r.words.1, r.words.2, r.words.3, r.index] {
                        b.extend(v.to_le_bytes());
                    }
                    b.extend(r.block.0);
                    b.extend([r.block.1, r.tail.0, r.tail.1]);
                    b
                });
                if let Some(b) = &order.builder {
                    assert_eq!(offset_of!(SubBuilder, s), 0);
                    assert_eq!(offset_of!(SubBuilder, b), 8);
                    self.vec(&b.s, 28, |r| [r.s.to_le_bytes().as_slice(), &r.b].concat());
                    self.scalar(&b.b, &b.b);
                    self.scalar(&b.f, &b.f.to_le_bytes());
                } else {
                    self.sentinel(self.at(&order.builder), 0);
                }
                let Grouping::Rate(v) = &order.grouping else {
                    unreachable!()
                };
                self.scalar(&order.grouping, &[3]);
                self.scalar(v, &v.to_le_bytes());
                return;
            }
            Proxy::SendAsset {
                destination,
                amount,
            } => {
                self.scalar(destination, destination);
                self.text(&amount.0);
                6
            }
        };
        self.sentinel(off, tag);
    }
    fn from_action(a: &Action, tag: u8) -> Self {
        let mut r = Self {
            base: a as *const _ as usize,
            fields: Vec::new(),
            allocations: Vec::new(),
        };
        r.put('b', 0, hex(&[tag]));
        match a {
            Action::RegisterAsset {
                max_gas,
                asset_request,
                dex,
                schema,
            } => r.register(
                max_gas,
                asset_request,
                asset_request.mode as u8,
                dex,
                schema,
            ),
            Action::RegisterAsset2 {
                max_gas,
                asset_request,
                dex,
                schema,
            } => r.register(
                max_gas,
                asset_request,
                asset_request.mode.clone() as u8,
                dex,
                schema,
            ),
            Action::SetOracle {
                dex,
                oracle_pxs,
                mark_pxs,
                external_perp_pxs,
            } => {
                r.text(&dex.0);
                r.map(&oracle_pxs.0 .0);
                r.map(&external_perp_pxs.0 .0);
                let v = &mark_pxs.0 .0;
                r.put(
                    'o',
                    r.at(v),
                    v.iter()
                        .map(|m| match m.0 .0 {
                            Map::Tree(_) => 't',
                            Map::Ring(_) => 'r',
                        })
                        .collect(),
                );
                if !v.is_empty() {
                    r.allocations.push(v.as_ptr() as usize);
                }
            }
            Action::HaltTrading { coin, is_halted } => {
                r.text(&coin.0);
                r.scalar(is_halted, &[*is_halted as u8]);
            }
            Action::InsertMarginTable {
                dex,
                margin_table: (description, tiers),
            } => {
                r.text(&dex.0);
                r.text(&description.0);
                r.vec(&tiers.0, 9, |v| {
                    let mut b = v.lower.to_le_bytes().to_vec();
                    b.push(v.leverage);
                    b
                });
            }
            Action::SetFeeRecipient { dex, fee_recipient } => {
                r.text(&dex.0);
                r.scalar(fee_recipient, fee_recipient);
            }
            Action::SetMarginTableIds(m) => r.map(m),
            Action::SetOpenInterestCaps(m) => r.map(m),
            Action::SetFundingMultipliers(m)
            | Action::SetFundingInterestRates(m)
            | Action::SetFundingClamps(m) => r.map(&m.0 .0),
            Action::SetSubDeployers { dex, sub_deployers } => {
                r.text(&dex.0);
                r.vec(&sub_deployers.0, 22, |v| {
                    let kind = match v.meta.1 {
                        Delegate::RegisterAsset => 0,
                        Delegate::SetOracle => 1,
                        _ => unreachable!(),
                    };
                    let mut b = vec![v.meta.0 as u8, kind];
                    b.extend(v.addr);
                    b
                });
            }
            Action::SetMarginModes(m) => r.map(m),
            Action::SetDeployerFees(m) => r.map(m),
            Action::DisableDex(dex) => r.text(&dex.0),
            Action::SetPerpAnnotation {
                coin,
                category,
                description,
                display_name,
                keywords,
            } => {
                r.text(&coin.0);
                r.text(&category.0);
                r.text(&description.0);
                if let Some(text) = &display_name.0 {
                    r.text(text);
                } else {
                    r.sentinel(r.at(display_name), 0);
                }
                let v = &keywords.0;
                r.put(
                    'w',
                    r.at(v),
                    v.iter()
                        .map(|s| hex(s.as_bytes()))
                        .collect::<Vec<_>>()
                        .join(","),
                );
                if !v.is_empty() {
                    r.allocations.push(v.as_ptr() as usize);
                }
                for s in v {
                    if !s.is_empty() {
                        r.allocations.push(s.as_ptr() as usize);
                    }
                }
            }
            Action::MigrateDexQuoteToken {
                dex,
                new_dex,
                schema,
            } => {
                r.text(&dex.0);
                r.text(&new_dex.0);
                r.schema(schema, &schema.full_name.0 .0 .0);
            }
            Action::Star { dex, operation } => {
                r.text(&dex.0);
                r.star(operation);
            }
        }
        r
    }
}

fn map_test() {
    // Additional Rust-only coverage beyond the interpreter's two empty-map forms.
    let mut ring = VecDeque::with_capacity(9);
    for i in 0..9 {
        ring.push_back((format!("C{i}"), format!("P{i}")));
    }
    for _ in 0..4 {
        let x = ring.pop_front().unwrap();
        ring.push_back(x);
    }
    assert!(!ring.as_slices().1.is_empty());
    let tree = ring.iter().cloned().collect();
    for m in [Map::Tree(tree), Map::Ring(ring)] {
        let mut a = Action::SetFundingClamps(Record(Input(m)));
        let b = a.clone();
        assert_eq!(a, b);
        let Action::SetFundingClamps(Record(Input(rows))) = &mut a else {
            unreachable!()
        };
        match rows {
            Map::Ring(v) => v.clear(),
            Map::Tree(v) => v.clear(),
        }
        assert_ne!(a, b);
    }
}

fn main() {
    map_test();
    let user = USER;
    for tag in 0..18 {
        for sub in 0..if tag == 17 { 8 } else { 1 } {
            for k in 0..4 {
                let a = make(tag, sub, k);
                let before = Image::from_action(&a, tag);
                if let Action::InsertMarginTable { margin_table, .. } = &a {
                    assert_eq!(margin(margin_table), *margin_table);
                }
                let mut results = String::new();
                for class in 0..5 {
                    for bits in 0..4 {
                        let mut state = State {
                            head: [0; 0x7b8 / 8],
                            portfolio: bits & 1 != 0,
                            unified: bits & 2 != 0,
                        };
                        state.head[0] = class;
                        state.head[1] = user.as_ptr() as u64;
                        state.head[3] = (k % 2) as u64;
                        let result = deploy(&a, &user, &mut state);
                        let code = match result {
                            Ok(Resp::Done) => 'D',
                            Err(Error::Class) => 'C',
                            Err(Error::Last) => 'E',
                            _ => unreachable!(),
                        };
                        let sent = SENT.with(|x| x.take());
                        if let Some(v) = sent {
                            assert_eq!(v, a);
                            assert_eq!(state.head[2], 1);
                            let after = Image::from_action(&v, tag);
                            assert_eq!(before.fields, after.fields);
                            assert!(after
                                .allocations
                                .iter()
                                .all(|p| !before.allocations.contains(p)));
                            assert_eq!(code, if k % 2 == 0 { 'D' } else { 'E' });
                        } else {
                            assert_eq!(state.head[2], 0);
                            assert_eq!(code, 'C');
                        }
                        results.push(code);
                    }
                }
                assert_eq!(a, make(tag, sub, k));
                println!("{tag}\t{sub}\t{k}\t{results}\t{}", before.fields.join(";"));
            }
        }
    }
}
