use super::*;
use std::sync::Mutex;
static OBSERVED: Mutex<Option<(u64, u64, u64, u8)>> = Mutex::new(None);
#[unsafe(export_name = "ledger")]
fn ledger_mock(_: &mut [u8; 0x308], r: Request) -> Result<(), Error> {
    let (tag, word) = match r.mode {
        Mode::Undelegate(x) => (0, x),
        Mode::Unchecked(x) => (1, x),
        Mode::Delegate(x) => (2, u64::from(x)),
    };
    assert!(
        r.now
            == Time {
                day: 0x4000,
                seconds: 0x5000,
                nanos: 0x6000
            }
    );
    assert_eq!(r.user, core::array::from_fn(|i| 0x31 + i as u8));
    assert_eq!(r.validator, core::array::from_fn(|i| 0x61 + i as u8));
    *OBSERVED.lock().unwrap() = Some((tag, word, r.amount, r.chain));
    Ok(())
}
#[unsafe(export_name = "registration")]
fn registration_mock(_: &[u8; 0x308], _: [u8; 20]) -> Result<Time, Error> {
    panic!("unexpected self delegation")
}
#[unsafe(export_name = "exempt")]
fn exempt_mock(_: u8) -> &'static () {
    panic!("unexpected self delegation")
}
#[unsafe(export_name = "lookup")]
fn lookup_mock(_: &(), _: &[u8; 20]) -> Option<&'static ()> {
    panic!("unexpected self delegation")
}
#[unsafe(export_name = "deadline")]
fn deadline_mock(_: Time, _: f64) -> Time {
    panic!("unexpected self delegation")
}
#[test]
fn all_raw_kinds_against_interpreted_target() {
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
    let lines = std::fs::read_to_string(std::env::var("TARGET_ROWS").unwrap()).unwrap();
    for line in lines.lines() {
        let v: Vec<u64> = line.split(',').map(|x| x.parse().unwrap()).collect();
        let mut e: Exchange = unsafe { std::mem::zeroed() };
        e.now = Time {
            day: 0x4000,
            seconds: 0x5000,
            nanos: 0x6000,
        };
        e.native = 1;
        e.chain = 3;
        let user = core::array::from_fn(|i| 0x31 + i as u8);
        let validator = core::array::from_fn(|i| 0x61 + i as u8);
        assert!(token_delegate(&mut e, &user, &validator, 500, v[0] as u8).is_ok());
        assert_eq!(
            OBSERVED.lock().unwrap().take(),
            Some((v[1], v[2], 500, 3)),
            "kind {}",
            v[0]
        );
    }
    assert_eq!(lines.lines().count(), 256);
}
