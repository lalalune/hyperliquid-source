//! Compare the shared Rust process function with the cases derived from
//! all three #115 handlers. Native tests construct only valid Rust values.
use super::*;
use std::cell::RefCell;

const TIME: Time = [0xd3d2d1d0, 0xd7d6d5d4, 0xdbdad9d8];
const MODE: u8 = 3;
const NICHE: u64 = 0x800000000000000d;

fn user(start: u8) -> User {
    std::array::from_fn(|i| start + i as u8)
}

fn outcome(word: u64) -> Outcome {
    match word {
        0 | 3 => Outcome::Data(ManuallyDrop::new("x".repeat(word as usize)), [73; 19]),
        v => match v.checked_sub(1 << 63).unwrap() {
            0 => Outcome::V1,
            1 => Outcome::V2,
            2 => Outcome::V3,
            3 => Outcome::V4,
            4 => Outcome::V5,
            5 => Outcome::V6,
            6 => Outcome::V7,
            7 => Outcome::V8,
            8 => Outcome::V9,
            9 => Outcome::V10,
            10 => Outcome::V11,
            11 => Outcome::V12,
            12 => Outcome::V13,
            _ => panic!("invalid outcome"),
        },
    }
}

fn action(row: &[&str], word: u64) -> Action {
    let text = row[14].to_owned();
    let flag = row[3] == "1";
    match row[1] {
        "D" => Action::D(text),
        "Q" => Action::Q(user(0x61), true),
        "C" => Action::C(text, user(0x61)),
        "P" => Action::P(text, flag),
        "G" => Action::G(text, flag),
        "O" => Action::O(outcome(word)),
        "E" => Action::E {
            token: 7,
            technical_staker: user(12),
            treasury_staker: user(13),
            treasury_evm_address: user(14),
            evm_rebalance_contract: user(15),
        },
        _ => panic!("invalid variant"),
    }
}

fn text_value(v: &Action) -> Option<&String> {
    match v {
        Action::D(s) | Action::C(s, _) | Action::P(s, _) | Action::G(s, _) => Some(s),
        _ => None,
    }
}

fn description(v: &Action) -> String {
    match v {
        Action::D(_) => "D:clone".into(),
        Action::Q(..) => "Q:copy".into(),
        Action::C(_, addr) => {
            assert_eq!(*addr, user(0x61));
            "C:clone,address".into()
        }
        Action::P(_, flag) => format!("P:clone,flag={}", u8::from(*flag)),
        Action::G(_, flag) => format!("G:clone,flag={}", u8::from(*flag)),
        Action::O(_) => "O:clone".into(),
        Action::E { .. } => "E:copy".into(),
    }
}

struct Probe {
    // Keeping the copies live catches aliasing even if the allocator
    // would otherwise reuse storage during the second clone.
    expected: Action,
    copies: Vec<Action>,
    buffers: Vec<usize>,
    alias: bool,
    accepted: Option<bool>,
    apply_ok: bool,
    lookup: Option<bool>,
    voter: Option<User>,
    dropped: usize,
    fault: Option<&'static str>,
}

impl Probe {
    fn check_fault(&self, site: &'static str) {
        if self.fault == Some(site) {
            std::panic::panic_any(site);
        }
    }

    fn keep(&mut self, vote: Action) {
        assert_eq!(vote, self.expected);
        if let Some(s) = text_value(&vote) {
            assert_eq!(s.capacity(), s.len());
            if !s.is_empty() {
                let ptr = s.as_ptr() as usize;
                assert!(!self.buffers.contains(&ptr));
                self.buffers.push(ptr);
            }
        }
        self.copies.push(vote);
    }
}

thread_local! {
    static STATE: RefCell<Option<Probe>> = const { RefCell::new(None) };
}

fn probe<R>(f: impl FnOnce(&mut Probe) -> R) -> R {
    STATE.with_borrow_mut(|p| f(p.as_mut().unwrap()))
}

pub(super) fn dropping_input() {
    probe(|p| p.dropped += 1);
}

pub(super) unsafe fn drop_outcome(value: &mut Outcome) {
    if let Outcome::Data(text, _) = value {
        // SAFETY: each clone owns a different String, released once.
        unsafe { ManuallyDrop::drop(text) };
    }
}

pub(super) fn lookup(stake: &Stake, who: &User) -> Option<User> {
    assert_eq!(stake[0], 19);
    assert_eq!(*who, user(0x31));
    probe(|p| {
        assert!(p.lookup.is_none() && p.copies.is_empty());
        p.check_fault("lookup");
        p.lookup = Some(p.alias);
        p.alias.then(|| user(0x81))
    })
}

pub(super) fn track(
    tracker: &mut Tracker,
    mode: u8,
    time: Time,
    voter: User,
    vote: Action,
    stake: &Stake,
) -> Result<bool, Error> {
    assert_eq!((tracker[0], mode, time, stake[0]), (11, MODE, TIME, 19));
    tracker[0] += 1;
    probe(|p| {
        assert!(p.voter.is_none() && p.copies.is_empty() && p.dropped == 0);
        p.voter = Some(voter);
        p.keep(vote);
        p.check_fault("track");
        p.accepted.ok_or(Error::Tracker)
    })
}

pub(super) fn apply_vote(vote: Action, ctx: &mut State) -> Result<(), Error> {
    assert_eq!(ctx.tracker[0], 12);
    probe(|p| {
        assert_eq!(p.copies.len(), 1);
        assert_eq!(p.dropped, 0);
        p.keep(vote);
        p.check_fault("apply");
        p.apply_ok.then_some(()).ok_or(Error::Apply)
    })
}

#[test]
fn replay_valid_rows() {
    let mut count = 0;
    let mut faults = 0;
    let mut machine_only = 0;
    let fixtures = std::fs::read_to_string("cases.tsv").unwrap();
    for line in fixtures.lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        let name = row[0];
        let word = u64::from_str_radix(&row[13][2..], 16).unwrap();
        if word == NICHE + 5 || matches!(row[16], "2" | "255") {
            machine_only += 1;
            continue;
        }
        let input = action(&row, word);
        let data = Probe {
            expected: action(&row, word),
            copies: vec![],
            buffers: text_value(&input)
                .map(|s| vec![s.as_ptr() as usize])
                .unwrap_or_default(),
            alias: row[15] == "yes",
            accepted: match row[16] {
                "err" => None,
                "1" => Some(true),
                "0" => Some(false),
                _ => panic!("invalid tracker case"),
            },
            apply_ok: row[17] == "ok",
            lookup: None,
            voter: None,
            dropped: 0,
            fault: None,
        };
        STATE.set(Some(data));
        let mut state = State {
            prefix: [0; 0x60],
            time: TIME,
            #[cfg(recording)]
            recorder: [0; 0xb70],
            gap: [0; 0xb9a - 0x6c],
            mode: MODE,
            tail: [0; 0xd88 - 0xb9b],
            stake: [19; (0x4058 - 0xd88) / 8],
            tracker: [11; 16],
        };
        let answer = process(&mut state, &user(0x31), Owned(ManuallyDrop::new(input)));
        let got = match answer {
            Ok(true) => "ok:1",
            Ok(false) => "ok:0",
            Err(Error::Tracker) => "err:0x2c,copied",
            Err(Error::Apply) => "err:0x37,copied",
            Err(_) => panic!("unexpected reply in {name}"),
        };
        assert_eq!(got, row[10], "{name}");
        let p = STATE.take().unwrap();
        let lookup = match p.lookup {
            Some(true) => "some",
            Some(false) => "none",
            None => "-",
        };
        assert_eq!(lookup, row[4], "{name}");
        let voter = match row[5] {
            "user" => user(0x31),
            "validator" => user(0x81),
            _ => panic!("invalid voter in {name}"),
        };
        assert_eq!(p.voter, Some(voter), "{name}");
        assert_eq!(p.copies.len(), 1 + usize::from(row[8] != "-"), "{name}");
        let tracker = match p.accepted {
            None => "err",
            Some(true) => "ok:1",
            Some(false) => "ok:0",
        };
        assert_eq!(tracker, row[6], "{name}");
        assert_eq!(description(&p.copies[0]), row[7], "{name}");
        if let Some(applied) = p.copies.get(1) {
            assert_eq!(if p.apply_ok { "ok" } else { "err" }, row[8], "{name}");
            assert_eq!(description(applied), row[9], "{name}");
        } else {
            assert_eq!((row[8], row[9]), ("-", "-"), "{name}");
        }
        let allocs = p
            .copies
            .iter()
            .filter_map(text_value)
            .filter(|s| !s.is_empty())
            .map(|s| s.capacity().to_string())
            .collect::<Vec<_>>();
        let sizes = if allocs.is_empty() {
            "-".to_string()
        } else {
            allocs.join(",")
        };
        assert_eq!(sizes, row[12], "{name}");
        assert_eq!(p.dropped, 1, "{name}");
        assert_eq!(row[11], "input");
        count += 1;

        // Panic at each external Rust contract boundary and check that the
        // owned input is dropped exactly once during the unwind.
        let checks: &[(&str, usize)] = match name {
            "O_word_3_signer" => &[("lookup", 0)],
            "D_len5_signer" => &[("track", 1), ("apply", 2)],
            _ => &[],
        };
        let mut data = p;
        for &(site, copies) in checks {
            let input = action(&row, word);
            data.copies.clear();
            data.buffers = text_value(&input)
                .map(|s| vec![s.as_ptr() as usize])
                .unwrap_or_default();
            data.voter = None;
            data.lookup = None;
            data.dropped = 0;
            data.fault = Some(site);
            state.tracker[0] = 11;
            STATE.set(Some(data));
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = process(&mut state, &user(0x31), Owned(ManuallyDrop::new(input)));
            }));
            let failure = result.expect_err("fault hook did not run");
            assert_eq!(failure.downcast_ref::<&str>(), Some(&site));
            data = STATE.take().unwrap();
            assert_eq!((data.dropped, data.copies.len()), (1, copies));
            faults += 1;
        }
    }
    assert_eq!(machine_only, 12);
    assert_eq!(count, 224);
    assert_eq!(faults, 3);
    println!("Rust differential rows {count}, interpreter-only controls {machine_only}, caught unwinds {faults}");
}
