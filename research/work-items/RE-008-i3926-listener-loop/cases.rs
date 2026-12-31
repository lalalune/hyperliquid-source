use super::*;
use Outcome::*;
use net_utils::channel::unbounded;
use net_utils::compress_prepend_size;
use net_utils::tcp::admission::{Admission, admit_network_peer};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::task::Waker;

const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 13);
const KEY: PeerKey = PeerKey {
    ip: IpAddr::V4(IP),
    listener_port: 4001,
};
fn accept(counts: &PeerCounts) -> Admission {
    admit_network_peer(
        counts,
        SocketAddr::new(KEY.ip, 60000),
        KEY.listener_port,
        |ip| ip == IP,
    )
}
fn stream(bytes: Vec<u8>, trace: &Record, step: usize, stall: bool) -> Stream<Input> {
    Stream::new(
        Input {
            bytes,
            trace: trace.clone(),
            step,
            paused: false,
            stall,
        },
        IP,
        KEY.listener_port,
    )
}
fn frame(payload: &[u8], flag: u8) -> Vec<u8> {
    let data = if flag == 1 {
        compress_prepend_size(payload).unwrap()
    } else {
        payload.to_vec()
    };
    let mut wire = (data.len() as u32).to_be_bytes().to_vec();
    wire.push(flag);
    wire.extend(data);
    wire
}
fn payload(kind: u8, id: u8) -> Vec<u8> {
    let mut buf = vec![id; 20];
    buf.extend([kind, 8, id]);
    buf
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
#[test]
fn lifecycle() {
    runtime().block_on(async {
        let mut cases = 0;
        for kind in 0..=6 {
            for flag in [0, 1, 2] {
                for step in [1, 7, usize::MAX] {
                    for closed in [false, true] {
                        for (decision, code) in [
                            (RejectedAddress, Some(0x22)),
                            (InvalidBody, Some(0x25)),
                            (IdentityMismatch, Some(0x26)),
                            (Deliver, None),
                            (Limited, None),
                        ] {
                            let counts = PeerCounts::new();
                            assert_eq!(accept(&counts), Admission::Admitted);
                            assert_eq!(accept(&counts), Admission::Admitted);
                            assert_eq!(accept(&counts), Admission::ClosedOverLimit);
                            let (tx, rx) = unbounded();
                            let mut receiver = Some(rx);
                            if closed {
                                drop(receiver.take());
                            }
                            let trace = Record::default();
                            let mut wire = Vec::new();
                            for id in 1..=3 {
                                wire.extend(frame(&payload(kind, id), flag));
                            }
                            let third = wire.len();
                            wire.extend(frame(&payload(kind, 4), flag));
                            let total = wire.len();
                            let script = [Deliver, Limited, decision, Deliver].into();
                            start(
                                stream(wire, &trace, step, false),
                                KEY,
                                counts.clone(),
                                tx,
                                script,
                                trace.clone(),
                            )
                            .await;
                            let mut expected = vec![1];
                            if matches!(decision, Deliver) {
                                expected.push(3);
                            }
                            if code.is_none() {
                                expected.push(4);
                            }
                            {
                                let r = trace.lock().unwrap();
                                assert_eq!(r.consumed, if code.is_none() { total } else { third });
                                assert_eq!(r.frames, if code.is_none() { 4 } else { 3 });
                                assert_eq!(r.queued, if closed { 0 } else { expected.len() });
                                assert_eq!(r.limited, 1 + usize::from(matches!(decision, Limited)));
                                assert_eq!(
                                    (r.failure, r.releases, r.closed, r.alerts),
                                    (code, 1, true, 0)
                                );
                            }
                            assert_eq!(counts.count(KEY), Some(1));
                            assert_eq!(accept(&counts), Admission::Admitted);
                            if let Some(mut rx) = receiver {
                                assert_eq!(rx.pending(), expected.len());
                                for id in expected {
                                    let Some(Task::Send(event)) = rx.recv().await else {
                                        panic!()
                                    };
                                    let Outbound::Bytes(data) = *event else {
                                        panic!()
                                    };
                                    assert_eq!(*data, payload(kind, id));
                                }
                                assert_eq!(rx.pending(), 0);
                                assert!(rx.recv().await.is_none());
                            }
                            cases += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 630);
    });
}
#[test]
fn prefix_and_read_failures() {
    runtime().block_on(async {
        for (mut wire, code, alerts) in [
            (frame(&[3; 19], 0), Some(0x21), 0),
            (frame(&[3; 20], 1), Some(0x21), 0),
            (frame(&payload(7, 3), 2), Some(0x21), 0),
            (vec![0, 0, 0, 0, 1], None, 0),
            (
                [11_000_001u32.to_be_bytes().as_slice(), &[0]].concat(),
                None,
                1,
            ),
        ] {
            let n = wire.len();
            wire.extend(frame(&payload(0, 7), 0));
            let counts = PeerCounts::new();
            assert_eq!(accept(&counts), Admission::Admitted);
            let (tx, rx) = unbounded();
            let trace = Record::default();
            start(
                stream(wire, &trace, 1, false),
                KEY,
                counts.clone(),
                tx,
                VecDeque::new(),
                trace.clone(),
            )
            .await;
            let r = trace.lock().unwrap();
            assert_eq!(
                (r.consumed, r.failure, r.alerts, r.closed, r.releases),
                (n, code, alerts, true, 1)
            );
            assert_eq!(counts.count(KEY), Some(0));
            assert_eq!(rx.pending(), 0);
        }
    });
}
#[test]
fn cancellation_after_rearm() {
    runtime().block_on(async {
        let first = frame(&payload(2, 9), 0);
        let second = frame(&payload(5, 3), 0);
        for split in 0..second.len() {
            let mut wire = first.clone();
            wire.extend(&second[..split]);
            let counts = PeerCounts::new();
            assert_eq!(accept(&counts), Admission::Admitted);
            let (tx, mut rx) = unbounded();
            let trace = Record::default();
            let n = wire.len();
            let mut job = start(
                stream(wire, &trace, 1, true),
                KEY,
                counts.clone(),
                tx,
                [Deliver].into(),
                trace.clone(),
            );
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..n + 5 {
                assert!(job.as_mut().poll(&mut cx).is_pending());
                if trace.lock().unwrap().consumed == n {
                    break;
                }
            }
            assert_eq!(rx.pending(), 1);
            drop(job);
            {
                let r = trace.lock().unwrap();
                assert_eq!(
                    (r.consumed, r.closed, r.releases, r.frames),
                    (n, true, 0, 1)
                );
            }
            assert_eq!(counts.count(KEY), Some(1));
            assert!(rx.recv().await.is_some());
            assert!(rx.recv().await.is_none());
        }
    });
}
