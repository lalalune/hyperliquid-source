use node_runtime::{
    NodeError,
    bincode_fork::{DecodeError, decode_from_slice, standard},
    gossip_rpc::verify_peer,
    net_utils::GossipRpcResponse,
};
use std::{
    cell::{Cell, RefCell},
    future::poll_fn,
    net::Ipv4Addr,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 19);

struct Connection<'a>(&'a RefCell<Vec<u16>>, u16);
impl Drop for Connection<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push(self.1);
    }
}

pub(crate) fn check(body: &[u8], script: &str) -> (Result<(), NodeError>, String, Vec<u16>) {
    let dropped = RefCell::new(Vec::new());
    let input = RefCell::new(script.chars());
    let trace = RefCell::new(String::new());
    let step = |op| {
        let trace = &trace;
        let input = &input;
        poll_fn(move |_| {
            trace.borrow_mut().push(op);
            match input.borrow_mut().next().expect("missing poll result") {
                'p' => Poll::Pending,
                's' => Poll::Ready(Ok(())),
                'f' => Poll::Ready(Err("offline")),
                _ => panic!("bad script"),
            }
        })
    };
    let mut check = pin!(verify_peer(
        IP,
        async |addr| {
            assert_eq!(*addr.ip(), IP);
            let op = match addr.port() {
                4002 => 'C',
                4001 => {
                    assert_eq!(&*dropped.borrow(), &[4002]);
                    'G'
                }
                _ => panic!("unexpected endpoint"),
            };
            step(op).await?;
            Ok(Connection(&dropped, addr.port()))
        },
        async |stream, body, wait| {
            assert_eq!(stream.1, 4002);
            assert_eq!(body, [1]);
            assert_eq!(wait, None);
            step('W').await
        },
        async |stream, timed, description, limit| {
            assert_eq!(stream.1, 4002);
            assert!(timed);
            assert_eq!(description, "gossip response 192.0.2.19");
            assert_eq!(limit, 10_000);
            step('R').await?;
            Ok(body.to_vec())
        },
        |duration| {
            let step = &step;
            async move {
                let op = match duration.as_secs() {
                    2 => 'S',
                    10 => 'T',
                    5 => 'U',
                    _ => panic!("unexpected timer"),
                };
                step(op).await.unwrap()
            }
        },
    ));
    let mut cx = Context::from_waker(Waker::noop());
    let result = loop {
        if let Poll::Ready(value) = check.as_mut().poll(&mut cx) {
            break value;
        }
    };
    assert_eq!(input.borrow_mut().next(), None);
    (result, trace.borrow().clone(), dropped.borrow().clone())
}

#[test]
fn verification_discards_all_decoded_replies_before_the_second_dial() {
    for body in [
        &[1, 0][..],
        &[2, 0],
        &[2, 1, 5, 6, 7, 8, 1, 9],
        &[0, 1, 0],
        &[0, 0, 0],
        &[1, 0, 255],
    ] {
        assert_eq!(
            check(body, "ssss"),
            (Ok(()), "CWRG".into(), vec![4002, 4001])
        );
    }
    for body in [
        &[][..],
        &[1],
        &[2, 2],
        &[0, 1, 7],
        &[0, 0, 1, 0],
        &[3],
        &[1, 1, 0, 1, 2, 3, 4, 2, 9],
    ] {
        let (err, calls, dropped) = check(body, "sss");
        assert!(
            matches!(err, Err(NodeError::GossipRpc(s)) if s.starts_with("request err: TcpRead::bincode err: "))
        );
        assert_eq!(calls, "CWR");
        assert_eq!(dropped, [4002]);
    }
}

#[test]
fn peer_rows_are_charged_before_deduplication_or_element_decode() {
    let config = standard().with_limit_bytes(10_000);
    let mut bytes = vec![1, 251, 160, 1];
    for _ in 0..416 {
        bytes.extend([0, 127, 0, 0, 1, 0, 1]);
    }
    assert_eq!(check(&bytes, "ssss").0, Ok(()));
    bytes[2] += 1;
    for _ in 0..2 {
        assert!(matches!(
            decode_from_slice::<GossipRpcResponse>(&bytes, config),
            Err(DecodeError::LimitExceeded)
        ));
        assert!(check(&bytes, "sss").0.is_err());
        bytes.extend([0, 127, 0, 0, 1, 0, 1]);
    }
}

#[test]
fn only_connect_retries_and_the_two_deadlines_have_distinct_errors() {
    let ok = &[1, 0];
    let timeout = Err(NodeError::GossipRpc(
        "request err: lu::timeout gossip_rpc_request: deadline has elapsed".into(),
    ));
    for (script, expected) in [
        ("ps", "CT"),
        ("fps", "CST"),
        ("sps", "CWT"),
        ("ssps", "CWRT"),
    ] {
        let (result, calls, dropped) = check(ok, script);
        assert_eq!(result, timeout);
        assert_eq!(calls, expected);
        assert_eq!(dropped.len(), usize::from(script.starts_with('s')));
    }
    for (script, expected) in [("sf", "CW"), ("ssf", "CWR")] {
        let (result, calls, dropped) = check(ok, script);
        assert_eq!(
            result,
            Err(NodeError::GossipRpc("request err: offline".into()))
        );
        assert_eq!(calls, expected);
        assert_eq!(dropped, [4002]);
    }
    for (script, expected) in [("sssf", "CWRG"), ("sssps", "CWRGU")] {
        assert_eq!(
            check(ok, script),
            (Err(NodeError::PeerTimeout), expected.into(), vec![4002])
        );
    }
    assert_eq!(
        check(ok, "fppssppsspps"),
        (Ok(()), "CSTSCWTWRGUG".into(), vec![4002, 4001])
    );
}

#[test]
fn ready_exchange_wins_on_the_retry_tick_even_when_the_timer_is_due() {
    let now = Cell::new(0);
    let dials = Cell::new(0);
    let mut task = pin!(verify_peer(
        IP,
        async |addr| {
            dials.set(dials.get() + 1);
            match addr.port() {
                4002 if now.get() < 10 => Err("refused"),
                4002 => Ok(()),
                4001 if now.get() == 15 => Ok(()),
                4001 => {
                    poll_fn(|_| {
                        if now.get() == 15 {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Pending
                        }
                    })
                    .await
                }
                _ => unreachable!(),
            }
        },
        async |_, _, _| Ok(()),
        async |_, _, _, _| Ok(vec![1, 0]),
        |d: Duration| {
            let end = now.get() + d.as_secs();
            let clock = &now;
            poll_fn(move |_| {
                if clock.get() >= end {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
        },
    ));
    let mut cx = Context::from_waker(Waker::noop());
    for t in 0..15 {
        now.set(t);
        assert!(task.as_mut().poll(&mut cx).is_pending());
    }
    now.set(15);
    assert_eq!(task.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
    assert_eq!(dials.get(), 7);
}

#[test]
fn failed_dial_outlives_retry_timer_on_cancellation_and_resume() {
    struct Tracked<'a>(&'a RefCell<Vec<&'static str>>, &'static str);
    impl std::fmt::Display for Tracked<'_> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.1)
        }
    }
    impl Drop for Tracked<'_> {
        fn drop(&mut self) {
            self.0.borrow_mut().push(self.1);
        }
    }

    for resume in [false, true] {
        let events = RefCell::new(Vec::new());
        let elapsed = Cell::new(false);
        {
            let mut task = pin!(verify_peer(
                IP,
                async |addr| {
                    assert_eq!(addr.port(), 4002);
                    events.borrow_mut().push("dial");
                    if elapsed.get() {
                        std::future::pending::<()>().await;
                    }
                    Err::<(), _>(Tracked(&events, "error dropped"))
                },
                async |_, _, _| unreachable!(),
                async |_, _, _, _| unreachable!(),
                async |duration| {
                    if duration == Duration::from_secs(2) {
                        let _timer = Tracked(&events, "timer dropped");
                        poll_fn(|_| {
                            if elapsed.get() {
                                Poll::Ready(())
                            } else {
                                Poll::Pending
                            }
                        })
                        .await
                    } else {
                        std::future::pending().await
                    }
                },
            ));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(*events.borrow(), ["dial"]);
            if resume {
                elapsed.set(true);
                assert!(task.as_mut().poll(&mut cx).is_pending());
            }
        }
        let mut expected = vec!["dial", "timer dropped", "error dropped"];
        if resume {
            expected.push("dial");
        }
        assert_eq!(*events.borrow(), expected);
    }
}
