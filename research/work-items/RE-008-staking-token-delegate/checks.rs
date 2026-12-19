use super::*;
use std::sync::{LazyLock, Mutex};

const NOW: Time = Time {
    day: 0x4000,
    seconds: 0x5000,
    nanos: 0x6000,
};
const REG: Time = Time {
    day: 0x3e00,
    seconds: 0x1234,
    nanos: 0x10,
};
fn user() -> Address {
    core::array::from_fn(|i| 0x31 + i as u8)
}
fn other() -> Address {
    core::array::from_fn(|i| 0x61 + i as u8)
}

struct Case {
    reg_error: bool,
    ledger_error: bool,
    exempt: bool,
    expiry: Time,
    events: Vec<String>,
}
static STATE: Mutex<Option<Case>> = Mutex::new(None);
fn record<R>(f: impl FnOnce(&mut Case) -> R) -> R {
    f(STATE.lock().unwrap().as_mut().unwrap())
}

#[unsafe(export_name = "release_error")]
fn release_mock(error: &mut Error) {
    if matches!(error, Error::Missing) {
        record(|c| c.events.push("drop10a".into()));
    }
}

#[unsafe(export_name = "registration")]
fn registration_mock(_: &[u8; 0x308], v: Address) -> Result<Time, Error> {
    assert_eq!(v, user());
    record(|c| {
        c.events.push("regtime".into());
        if c.reg_error {
            Err(Error::Registration)
        } else {
            Ok(REG)
        }
    })
}

#[unsafe(export_name = "exempt")]
fn exempt_mock(chain: u8) -> &'static Exemptions {
    static HIT: LazyLock<Exemptions> = LazyLock::new(|| Exemptions::from([(user(), ())]));
    static MISS: LazyLock<Exemptions> = LazyLock::new(|| Exemptions::from([(other(), ())]));
    let hit = record(|c| {
        c.events.push(format!("exempt:{chain}"));
        c.exempt
    });
    if hit { &HIT } else { &MISS }
}

#[unsafe(export_name = "deadline")]
fn deadline_mock(t: Time, seconds: f64) -> Time {
    assert_eq!(t, REG);
    record(|c| {
        c.events
            .push(format!("deadline:reg:{:#x}", seconds.to_bits()));
        c.expiry
    })
}
#[unsafe(export_name = "ledger")]
fn ledger_mock(_: &mut [u8; 0x308], r: Request) -> Result<(), Error> {
    let (tag, word) = match r.mode {
        Mode::Undelegate(x) => (0, x),
        Mode::Unchecked(x) => (1, x),
        Mode::Delegate(x) => (2, u64::from(x)),
    };
    assert_eq!(r.now, NOW);
    assert_eq!(r.user, user());
    let name = if r.validator == user() {
        "user"
    } else {
        assert_eq!(r.validator, other());
        "other"
    };
    record(|c| {
        c.events.push(format!(
            "delegate:{tag}:{word}:{}:user:{name}:{}:ok",
            r.amount, r.chain
        ));
        if c.ledger_error {
            Err(Error::Ledger)
        } else {
            Ok(())
        }
    })
}

#[test]
fn layouts() {
    assert_eq!(std::mem::offset_of!(Exchange, now), 0x60);
    assert_eq!(std::mem::offset_of!(Exchange, native), 0x80);
    assert_eq!(std::mem::offset_of!(Exchange, chain), 0xb9a);
    assert_eq!(std::mem::offset_of!(Exchange, staking), 0xd88);
    assert_eq!(std::mem::offset_of!(Exchange, minimum), 0x1090);
    assert_eq!(std::mem::size_of::<Result<(), Error>>(), 112);
    assert_eq!(std::mem::align_of::<Result<(), Error>>(), 16);
    for (field, offset) in [
        (std::mem::offset_of!(Request, mode), 0),
        (std::mem::offset_of!(Request, amount), 16),
        (std::mem::offset_of!(Request, now), 24),
        (std::mem::offset_of!(Request, user), 36),
        (std::mem::offset_of!(Request, validator), 56),
        (std::mem::offset_of!(Request, chain), 76),
    ] {
        assert_eq!(field, offset);
    }
}

#[test]
fn interpreted_target() {
    let rows = std::fs::read_to_string(std::env::var("TARGET_ROWS").unwrap()).unwrap();
    assert_eq!(rows.lines().count(), 276);
    for line in rows.lines() {
        let v: Vec<_> = line.split('\t').collect();
        let mut e: Exchange = unsafe { std::mem::zeroed() };
        e.now = NOW;
        e.native = v[1].parse().unwrap();
        e.chain = 3;
        e.minimum = 777000;
        let validator = if v[4] == "1" { user() } else { other() };
        *STATE.lock().unwrap() = Some(Case {
            reg_error: v[5] == "149",
            exempt: v[6] == "1",
            ledger_error: v[7] == "267",
            expiry: Time {
                day: v[8].parse().unwrap(),
                seconds: v[9].parse().unwrap(),
                nanos: v[10].parse().unwrap(),
            },
            events: Vec::new(),
        });
        let result = token_delegate(
            &mut e,
            &user(),
            &validator,
            v[2].parse().unwrap(),
            v[3].parse().unwrap(),
        );
        let tag = match &result {
            Ok(()) => "0x1a2",
            Err(Error::Zero) => "0x33",
            Err(Error::Missing) => "0x10a",
            Err(Error::Registration) => "0x95",
            Err(Error::Ledger) => "0x10b",
            _ => panic!("unexpected result"),
        };
        let events = record(|c| c.events.join(";"));
        assert_eq!((tag, events.as_str()), (v[11], v[12]), "{}", v[0]);
        drop(result);
    }
}
