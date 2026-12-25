//! Offline model tests. The expected event order comes from the linked writer and
//! its key-writing callees, as recorded in fields.tsv by verify.py.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod writer;
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::mem::{offset_of, size_of};
use std::rc::Rc;
use writer::*;

#[derive(Clone, Copy)]
enum RowsCase {
    Empty,
    Wrapped,
    Tree,
}

fn rows<const N: usize, const TAG: usize>(case: RowsCase) -> Map<N, TAG> {
    let row = |n| Row([TAG as u8 * 16 + n; N]);
    match case {
        RowsCase::Empty => Map::Ring(VecDeque::new()),
        RowsCase::Wrapped => {
            let mut ring = VecDeque::with_capacity(4);
            for n in 0..4 {
                ring.push_back((row(n), ()));
            }
            ring.pop_front();
            ring.pop_front();
            ring.push_back((row(4), ()));
            ring.push_back((row(5), ()));
            assert!(!ring.as_slices().1.is_empty());
            Map::Ring(ring)
        }
        RowsCase::Tree => {
            let mut tree = BTreeMap::new();
            for n in [9, 8, 11, 7, 9] {
                tree.insert(row(n), ());
            }
            Map::Tree(tree)
        }
    }
}

fn state(case: RowsCase, some: bool) -> State {
    let exchange = Exchange {
        token_id_to_token: rows(case),
        daily_exchange_scaled_and_raw_vlms: rows(case),
        token_to_genesis: rows(case),
        token_to_max_supply: rows(case),
        referrer_states: rows(case),
        code_to_referrer: rows(case),
        allow_duplicate_token_names: true,
        trials_disabled: false,
        pdl: true,
        spot_disabled: false,
        evm_enabled: true,
        hip3_no_cross: false,
        dex_abstraction_enabled: true,
        chn: 1,
        hcm: 2,
        pmu: 0,
        pmn: 42,
        referral_bucket_millis: 86_400_000,
        total_fees_collected: 20,
        total_spot_fees_collected: 21,
        post_only_until_height: u64::MAX,
        prune_agent_idx: 17,
        initial_usdc_evm_system_balance: 1 << 63,
        native_token: some.then_some(0),
        scheduled_freeze_height: some.then_some(u64::MAX),
        hlp_start_of_day_account_value: some.then_some(177),
        max_order_distance_from_anchor: f64::from_bits(0x7ff8000000002718),
        max_hlp_withdraw_fraction_per_day: -0.0,
        partial_liquidation_cooldown: some.then_some(f64::NEG_INFINITY),
        ..Exchange::default()
    };
    State {
        exchange: Box::new(exchange),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Map(u32),
    Array(u32),
    Key(String),
    Record(usize),
    Newtype(usize, String),
    U64(u64),
    U8(u8),
    Bool(bool),
    F64(u64),
    OptionU64(Option<u64>),
    OptionF64(Option<u64>),
    Rows(usize, Vec<Vec<u8>>),
}

fn events(named: bool, case: RowsCase, some: bool) -> Vec<Event> {
    let header = |n| {
        if named {
            Event::Map(n)
        } else {
            Event::Array(n)
        }
    };
    let mut want = vec![header(1)];
    let mut map_number = 0;
    for line in include_str!("fields.tsv").lines().skip(1) {
        let cells: Vec<_> = line.split('\t').collect();
        let key = cells[0].rsplit('.').next().unwrap();
        if named {
            want.push(Event::Key(key.to_owned()));
        }
        if cells[6] != "-" {
            want.push(header(cells[6].parse().unwrap()));
            continue;
        }
        let offset = || usize::from_str_radix(cells[5].strip_prefix("0x").unwrap(), 16).unwrap();
        want.push(match key {
            "aux" => Event::Array(0),
            "pdl" | "allow_duplicate_token_names" | "evm_enabled" | "dex_abstraction_enabled" => {
                Event::Bool(true)
            }
            "spot_disabled" | "trials_disabled" | "hip3_no_cross" => Event::Bool(false),
            "chn" => Event::U8(1),
            "hcm" => Event::U8(2),
            "pmu" => Event::U64(0),
            "pmn" => Event::U64(42),
            "total_fees_collected" => Event::U64(20),
            "total_spot_fees_collected" => Event::U64(21),
            "referral_bucket_millis" => Event::U64(86_400_000),
            "post_only_until_height" => Event::U64(u64::MAX),
            "initial_usdc_evm_system_balance" => Event::U64(1 << 63),
            "prune_agent_idx" => Event::U64(17),
            "max_order_distance_from_anchor" => Event::F64(0x7ff8000000002718),
            "max_hlp_withdraw_fraction_per_day" => Event::F64(1 << 63),
            "native_token" => Event::OptionU64(some.then_some(0)),
            "scheduled_freeze_height" => Event::OptionU64(some.then_some(u64::MAX)),
            "hlp_start_of_day_account_value" => Event::OptionU64(some.then_some(177)),
            "partial_liquidation_cooldown" => {
                Event::OptionF64(some.then_some(f64::NEG_INFINITY.to_bits()))
            }
            _ if cells[8] != "-" => {
                let stride = cells[8].parse().unwrap();
                let ordinals: &[u8] = match case {
                    RowsCase::Empty => &[],
                    RowsCase::Wrapped => &[2, 3, 4, 5],
                    RowsCase::Tree => &[7, 8, 9, 11],
                };
                let tag = map_number;
                map_number += 1;
                Event::Rows(
                    tag,
                    ordinals
                        .iter()
                        .map(|n| vec![tag as u8 * 16 + n; stride])
                        .collect(),
                )
            }
            _ if cells[7] != "-" => Event::Newtype(offset(), cells[7].to_owned()),
            _ => Event::Record(offset()),
        });
    }
    assert_eq!(map_number, 6);
    assert_eq!(want.len(), if named { 241 } else { 121 });
    want
}

struct Sink {
    base: usize,
    seen: Rc<RefCell<Vec<Event>>>,
    fail: Option<usize>,
}

impl Sink {
    fn event(&self, event: Event) -> bool {
        let mut seen = self.seen.borrow_mut();
        let fail_here = self.fail == Some(seen.len());
        seen.push(event);
        fail_here
    }
}

impl Backend for Sink {
    fn map(&mut self, n: u32) -> Result<Marker, ValueWriteError> {
        if self.event(Event::Map(n)) {
            return Err(ValueWriteError::Marker(io::Error::other("map")));
        }
        Ok(if n < 16 {
            Marker::FixMap(n as u8)
        } else {
            Marker::Map16
        })
    }
    fn array(&mut self, n: u32) -> Result<Marker, ValueWriteError> {
        if self.event(Event::Array(n)) {
            return Err(ValueWriteError::Marker(io::Error::other("array")));
        }
        Ok(if n < 16 {
            Marker::FixArray(n as u8)
        } else {
            Marker::Array16
        })
    }
    fn key(&mut self, key: &str) -> Result<(), ValueWriteError> {
        if self.event(Event::Key(key.into())) {
            return Err(ValueWriteError::Data(io::Error::other(key.to_owned())));
        }
        Ok(())
    }
    fn field(&mut self, name: &str, value: Value<'_, '_>) -> Done {
        let offset = |data: &[u8]| data.as_ptr() as usize - self.base;
        let event = match value {
            Value::Record(data) => Event::Record(offset(data)),
            Value::Newtype(_, data) => Event::Newtype(offset(data), name.into()),
            Value::Word(n) => Event::U64(n),
            Value::Float(n) => Event::F64(n.to_bits()),
            Value::Optional(n) => Event::OptionU64(n),
            Value::OptionalFloat(n) => Event::OptionF64(n.map(f64::to_bits)),
            Value::Bool(x) => Event::Bool(x),
            Value::Switch(n) => Event::U8(n),
            Value::Rows(tag, r) => Event::Rows(tag, r.map(|x| x.to_vec()).collect()),
        };
        if self.event(event) {
            return Err(Error::Syntax(format!("field {}", self.fail.unwrap())));
        }
        Ok(())
    }
}

fn run(state: &State, named: bool, fail: Option<usize>) -> (Done, Vec<Event>) {
    let seen = Rc::new(RefCell::new(Vec::new()));
    let sink = Sink {
        base: state.exchange.as_ref() as *const _ as usize,
        seen: seen.clone(),
        fail,
    };
    let mut output = Output {
        backend: Box::new(sink),
    };
    let mut se = Serializer {
        output: &mut output,
        depth: 1024,
        human_readable: false,
        named,
        bytes: 0,
    };
    let result = write_state(state, &mut se);
    drop(output);
    let trace = Rc::into_inner(seen).unwrap().into_inner();
    (result, trace)
}

#[test]
fn compact_layout_and_carriers() {
    assert_eq!(size_of::<Exchange>(), 0x27a8);
    assert_eq!(size_of::<Map<24, 0>>(), 32);
    assert_eq!(offset_of!(Exchange, token_id_to_token), 0x2f8);
    assert_eq!(offset_of!(Exchange, referrer_states), 0x8d0);
    assert_eq!(offset_of!(Exchange, hyper_evm), 0x1108);
    assert_eq!(offset_of!(Exchange, pmi), 0x2790);
    assert_eq!(offset_of!(Serializer, named), 11);
    assert_eq!(size_of::<Result<Marker, ValueWriteError>>(), 16);
    assert_eq!(size_of::<Done>(), 24);
}

#[test]
fn wire_order_named_and_positional() {
    for case in [RowsCase::Empty, RowsCase::Wrapped, RowsCase::Tree] {
        for some in [false, true] {
            let s = state(case, some);
            for named in [false, true] {
                let (result, seen) = run(&s, named, None);
                result.unwrap();
                assert_eq!(seen, events(named, case, some));
            }
        }
    }
}

#[test]
fn every_backend_failure_stops_immediately() {
    let s = state(RowsCase::Wrapped, true);
    for named in [true, false] {
        let want = events(named, RowsCase::Wrapped, true);
        for (index, item) in want.iter().enumerate() {
            let (result, seen) = run(&s, named, Some(index));
            assert_eq!(seen, want[..=index]);
            match (item, result.unwrap_err()) {
                (Event::Map(_), Error::Write(ValueWriteError::Marker(e))) => {
                    assert_eq!(e.to_string(), "map")
                }
                (Event::Array(_), Error::Write(ValueWriteError::Marker(e))) => {
                    assert_eq!(e.to_string(), "array")
                }
                (Event::Key(key), Error::Write(ValueWriteError::Data(e))) => {
                    assert_eq!(&e.to_string(), key)
                }
                (_, Error::Syntax(msg)) => assert_eq!(msg, format!("field {index}")),
                (_, other) => panic!("incorrect result at {index} {other:?}"),
            }
        }
    }
}
