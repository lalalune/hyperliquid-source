//! #115 live search at 0x5a82670. Only the caller is under test.
//! The supplied clock and ready ticks model normal timer registration.
#![cfg(unix)]

use net_utils::{PeerEntry, gossip::TcpGreeting};
use node_runtime::{
    Chain, GossipConfigInner, NodeError, SharedStreamMsg,
    gossip_config::GossipStartup,
    gossip_rpc::wire::Client,
    peer_sync::{
        ExecutionWait, NvExecution, NvForwardIo, NvPeerIo, NvSender, NvStream, NvStreamError,
        NvStreamIo,
    },
};
use node115_base::time::NaiveDateTime;
use node115_nested_certificate_decision::{
    Context as Verification,
    history::{Rounds, StakeHistory},
};
use std::{
    future::poll_fn,
    net::Ipv4Addr,
    pin::pin,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

struct Search<'a> {
    now: &'a AtomicU64,
    attempts: &'a AtomicU64,
    reply: bool,
}

impl NvStreamIo for Search<'_> {
    fn now(&mut self) -> NaiveDateTime {
        unreachable!()
    }
    fn closed(&mut self) -> bool {
        unreachable!()
    }
    fn override_fraction(&mut self) -> Option<f64> {
        unreachable!()
    }
    fn warn(&mut self, _: ExecutionWait) {
        unreachable!()
    }
    fn wait(&mut self, _: Duration) {
        unreachable!()
    }
    fn send(&mut self, _: Client) -> bool {
        unreachable!()
    }
}

impl NvForwardIo<()> for Search<'_> {
    fn lagged(&mut self, _: Ipv4Addr, _: u64) {
        unreachable!()
    }
    fn send_tx(&mut self, _: SharedStreamMsg) -> bool {
        unreachable!()
    }
    fn disconnected(&mut self, _: Ipv4Addr, error: Option<&NvStreamError<()>>) {
        assert!(matches!(
            error,
            Some(NvStreamError::Node(NodeError::PeerNoQuorumL1Hash))
        ));
    }
}

// The first discovery straddles the point five seconds after failure.
const DISCOVERED: u64 = 7_999_000_001;

impl NvPeerIo<()> for Search<'_> {
    type Stream = ();
    fn random_word(&mut self) -> u64 {
        unreachable!()
    }
    fn connecting(&mut self, _: Ipv4Addr) {
        assert!(self.attempts.fetch_add(1, Relaxed) < 3);
    }
    async fn connect(&mut self, _: Ipv4Addr, _: Chain, _: TcpGreeting) -> Result<(), NodeError> {
        Err(NodeError::PeerNoQuorumL1Hash)
    }
    async fn discover(&mut self, _: Ipv4Addr) -> Result<Vec<PeerEntry>, NodeError> {
        poll_fn(|_| {
            if self.now.load(Relaxed) < DISCOVERED {
                Poll::Pending
            } else if self.reply {
                Poll::Ready(Ok(vec![]))
            } else {
                Poll::Ready(Err(NodeError::PeerTimeout))
            }
        })
        .await
    }
    fn start_reader(&mut self, _: Ipv4Addr, _: (), _: NvSender) {
        unreachable!()
    }
}

#[test]
fn discovery_does_not_spend_the_retry_delay() {
    for (discover, reply) in [(true, true), (true, false), (false, false)] {
        let now = AtomicU64::new(0);
        let attempts = AtomicU64::new(0);
        let mut io = Search {
            now: &now,
            attempts: &attempts,
            reply,
        };
        let mut cfg =
            GossipConfigInner::default_for_chain(Chain::Testnet, vec![Ipv4Addr::LOCALHOST])
                .unwrap();
        cfg.try_new_peers = discover;
        let mut source = GossipStartup::Fixed(cfg);
        let execution = Mutex::new(NvExecution {
            context: Verification {
                pair: [3, 11],
                quorum_fraction_bits: 0.7f64.to_bits(),
            },
            history: StakeHistory::new(Rounds::tree([]), 0, 0, 0),
            proposers: (),
        });
        let mut stream = NvStream::new(0);
        let deadlines = Mutex::new(Vec::new());
        let mut task = pin!(stream.forward_client_blocks(
            &mut source,
            [3, 11],
            &execution,
            &mut io,
            async |_, _, _, _| unreachable!(),
            |_, _, _| unreachable!(),
            |delay| {
                let clock = &now;
                let deadline = clock.load(Relaxed) + u64::try_from(delay.as_nanos()).unwrap();
                deadlines.lock().unwrap().push(deadline);
                // 0x5cead70..0x5ceae3e with a zero timer origin.
                let tick = deadline.div_ceil(1_000_000);
                poll_fn(move |_| {
                    if clock.load(Relaxed) / 1_000_000 >= tick {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
            }
        ));
        let mut cx = Context::from_waker(Waker::noop());
        let mut poll = |ns, count, expected: &[u64]| {
            now.store(ns, Relaxed);
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(attempts.load(Relaxed), count, "time {ns}");
            assert_eq!(*deadlines.lock().unwrap(), expected, "time {ns}");
        };
        if discover {
            poll(0, 1, &[]);
            poll(5_000_000_000, 1, &[]);
            poll(DISCOVERED - 1, 1, &[]);
        }
        let (start, deadline, ready) = if discover {
            (DISCOVERED, 12_999_000_001, 13_000_000_000)
        } else {
            (0, 5_000_000_000, 5_000_000_000)
        };
        poll(start, 1, &[deadline]);
        poll(start + 1, 1, &[deadline]);
        poll(ready - 1, 1, &[deadline]);
        let next = ready + 5_000_000_000;
        poll(ready, 2, &[deadline, next]);
        poll(next - 1, 2, &[deadline, next]);
        poll(next, 3, &[deadline, next, next + 5_000_000_000]);
        println!(
            "discover={discover} reply={reply} deadlines_ns={:?}",
            deadlines.lock().unwrap()
        );
    }
}
