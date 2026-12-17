#[path = "../owned-completion/check.rs"]
mod prior;
use node115_lz4_decode::decode;
use node115_owned_tcp_receive::{Event, Outcome, Receiver};
use node115_tcp_frame_plan::Header;
use std::time::Duration;

use std::cell::RefCell;
use std::sync::atomic::Ordering::Relaxed;

thread_local! {
    static TRACE: RefCell<Vec<String>> = const {RefCell::new(Vec::new())};
}
fn log(message: impl Into<String>) {
    TRACE.with_borrow_mut(|v| v.push(message.into()));
}
fn trace() -> Vec<String> {
    TRACE.take()
}

#[unsafe(export_name = "draw")]
fn choose(n: usize) -> bool {
    assert_eq!(n, 50);
    log("draw");
    SELECT.with(|v| v.get())
}
thread_local! {static SELECT:std::cell::Cell<bool>=const{std::cell::Cell::new(true)};}

fn meter(port: u16) -> Meter {
    Meter {
        raw: Arc::new(AtomicU64::new(0)),
        encoded: Arc::new(AtomicU64::new(0)),
        blocks: Arc::new(AtomicU64::new(0)),
        port,
        out: Direction::In,
    }
}
fn run(m: &Meter, flag: u8, wire: &[u8], times: &[Duration]) -> bool {
    let mut r = Receiver::new(
        Header {
            payload_len: wire.len() as u32,
            flag,
        },
        20,
    )
    .unwrap();
    let mut times = times.iter();
    for e in [
        Event::<()>::Pending,
        Event::Bytes(&wire[..1]),
        Event::Bytes(&wire[1..]),
    ] {
        let res = r.step_frame_timed(
            e,
            |w, n| {
                log("decode");
                decode(w, n)
            },
            || {
                log("clock");
                *times.next().unwrap()
            },
            |_, _| panic!(),
            |raw, encoded, secs| sample(m, raw as u64, encoded as u64, secs),
        );
        match res {
            Ok(Outcome::Complete { payload, .. }) => {
                assert_eq!(payload, if flag == 1 { vec![42] } else { wire.to_vec() })
            }
            Ok(Outcome::Pending | Outcome::Progress) => continue,
            Err(_) => {
                assert!(times.next().is_none());
                return false;
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(!r.is_live() && times.next().is_none());
    true
}
const WIRE: &[u8] = &[9, 0, 0, 0, 0x10, 42];

#[test]
fn charge_before_selection_and_share_by_port() {
    let m = meter(4002);
    let times = [Duration::new(3, 900_000_000), Duration::new(5, 150_000_000)];
    SELECT.set(false);
    assert!(run(&m, 1, WIRE, &times));
    assert_eq!(trace(), ["clock", "decode", "clock", "draw"]);
    assert_eq!(
        (
            m.raw.load(Relaxed),
            m.encoded.load(Relaxed),
            m.blocks.load(Relaxed)
        ),
        (1, 6, 1)
    );
    SELECT.set(true);
    assert!(run(&m, 1, WIRE, &times));
    assert_eq!(
        trace(),
        [
            "clock",
            "decode",
            "clock",
            "draw",
            "tcp_lz4/in_4002 0.05",
            "1.25"
        ]
    );
    let other = meter(4002);
    assert!(run(&other, 1, WIRE, &[times[1], times[0]]));
    assert_eq!(trace(), ["clock", "decode", "clock", "draw", "0"]);
    assert_eq!(m.blocks.load(Relaxed), 2);
    assert_eq!(other.blocks.load(Relaxed), 1);
}

#[test]
fn no_success_no_charge() {
    let m = meter(4004);
    for flag in 0..=255 {
        if flag != 1 {
            assert!(run(&m, flag, WIRE, &[]));
        }
    }
    assert!(trace().is_empty());
    assert!(!run(&m, 1, &WIRE[..5], &[Duration::ZERO]));
    assert_eq!(trace(), ["clock", "decode"]);
    assert_eq!(m.blocks.load(Relaxed), 0);
}

#[test]
fn port_selector_and_unsigned_duration() {
    for (port, expected) in [
        (4004, "tcp_lz4/in_4004 0.05"),
        (4003, "tcp_lz4/in_4003 0.001"),
    ] {
        let m = meter(port);
        assert!(run(
            &m,
            1,
            WIRE,
            &[Duration::ZERO, Duration::new(1 << 63, 1)]
        ));
        assert_eq!(
            trace(),
            [
                "clock",
                "decode",
                "clock",
                "draw",
                expected,
                "9223372036854776000"
            ]
        );
    }
}

#[test]
fn full_chunk_progress_before_failed_decode() {
    // A single byte of output capacity and an invalid zero match offset.
    let mut wire = vec![0u8; 4_000_000];
    wire[0] = 1;
    let mut r = Receiver::new(
        Header {
            payload_len: 4_000_000,
            flag: 1,
        },
        4_000_000,
    )
    .unwrap();
    let result = r.step_frame_timed(
        Event::<()>::Bytes(&wire),
        |w, n| {
            log("decode");
            decode(w, n)
        },
        || {
            log("clock");
            Duration::ZERO
        },
        |read, total| {
            assert_eq!((read, total), (4_000_000, 4_000_000));
            log("progress")
        },
        |_, _, _| panic!(),
    );
    assert!(result.is_err());
    assert_eq!(trace(), ["progress", "clock", "decode"]);
    assert!(!r.is_live());
}
