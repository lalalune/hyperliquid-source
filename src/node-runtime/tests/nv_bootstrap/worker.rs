//! Run #115 search schedules with a real override file and injectable network edges.
use super::*;
use net_utils::{
    PeerEntry,
    gossip::{BroadcastGroup, TcpGreeting, TcpId},
};
use node_runtime::{
    Chain, GossipConfigInner, OVERRIDE_GOSSIP_CONFIG_FILENAME, SharedStreamMsg,
    gossip_config::GossipStartup,
    gossip_rpc::wire::ReplayPayload,
    peer_sync::{NvForwardIo, NvPeerIo, NvSender, NvWorkerExit},
};
use std::{
    fs::{self, File},
    future::poll_fn,
    path::PathBuf,
    pin::pin,
    task::{Context as Cx, Poll, Waker},
    time::UNIX_EPOCH,
};

const CASES: &str =
    include_str!("../../../../research/work-items/RE-012-node115-gossip-nv-worker/decisions.tsv");
const REFILLS: &str = include_str!(
    "../../../../research/work-items/RE-012-node115-gossip-nv-worker/exhausted-retry/positions.log"
);
type Log = Mutex<Vec<String>>;

struct Override(PathBuf);

impl Override {
    fn create() -> Self {
        let dir = std::env::temp_dir().join(format!("node115-nv-worker-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn set(&self, config: &GossipConfigInner, time: u64) {
        let path = self.0.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
        let ips = config
            .root_ips()
            .map(|ip| format!(r#"{{"Ip":"{ip}"}}"#))
            .collect::<Vec<_>>()
            .join(",");
        let json = format!(
            r#"{{"chain":"{:?}","root_node_ips":[{}],"try_new_peers":{},"split_client_blocks":{}}}"#,
            config.chain, ips, config.try_new_peers, config.split_client_blocks
        );
        fs::write(&path, json).unwrap();
        File::open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(time))
            .unwrap();
    }
}
impl Drop for Override {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn ip(tail: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, tail)
}

fn config(s: &str, chain: Chain) -> GossipConfigInner {
    let mut fields = s.split(':');
    let roots = fields
        .next()
        .unwrap()
        .bytes()
        .map(|n| ip(n - b'0'))
        .collect();
    let mut cfg = GossipConfigInner::default_for_chain(chain, roots).unwrap();
    cfg.try_new_peers = fields.next().unwrap() == "1";
    cfg.split_client_blocks = fields.next().unwrap() == "1";
    cfg
}

fn log(events: &Log, event: impl Into<String>) {
    events.lock().unwrap().push(event.into());
}

async fn pause(events: &Log, kind: &str) {
    let mut first = true;
    poll_fn(|cx| {
        if std::mem::take(&mut first) {
            log(events, kind);
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await
}

struct Network<'a> {
    events: &'a Log,
    live: &'a Client,
    plans: Vec<&'a [u8]>,
    replace: Option<(&'a Override, GossipConfigInner)>,
    words: std::vec::IntoIter<u64>,
    peers: Option<Vec<PeerEntry>>,
    selected: Option<Ipv4Addr>,
    session: usize,
    pending: bool,
}

impl NvStreamIo for Network<'_> {
    fn now(&mut self) -> NaiveDateTime {
        if self.session < self.plans.len() {
            log(self.events, "reload");
        }
        NaiveDateTime::MIN + Duration::from_secs(6 * self.session as u64)
    }
    fn closed(&mut self) -> bool {
        true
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

impl NvForwardIo<()> for Network<'_> {
    fn lagged(&mut self, _: Ipv4Addr, _: u64) {
        unreachable!()
    }
    fn send_tx(&mut self, _: SharedStreamMsg) -> bool {
        unreachable!()
    }
    fn disconnected(&mut self, peer: Ipv4Addr, error: Option<&NvStreamError<()>>) {
        assert_eq!(self.selected.take(), Some(peer));
        match error {
            None => {
                log(self.events, "closed");
                log(self.events, "disconnect");
            }
            Some(NvStreamError::Node(NodeError::NvStreamClientBlockSend(_))) => {
                log(self.events, "tag57");
                log(self.events, "disconnect");
            }
            Some(NvStreamError::Node(
                NodeError::PeerInconsistentGreeting | NodeError::PeerNoQuorumL1Hash,
            )) => log(self.events, "failed"),
            other => panic!("{other:?}"),
        }
    }
}

impl NvPeerIo<()> for Network<'_> {
    type Stream = Ipv4Addr;

    fn retrying_from_initial_list(&mut self) {
        assert!(self.selected.is_none());
        log(self.events, "refill");
    }
    fn random_word(&mut self) -> u64 {
        log(self.events, "draw");
        self.words.next().unwrap()
    }
    fn connecting(&mut self, peer: Ipv4Addr) {
        assert!(self.selected.replace(peer).is_none());
        log(self.events, "attempt");
    }
    async fn connect(
        &mut self,
        peer: Ipv4Addr,
        chain: Chain,
        greeting: TcpGreeting,
    ) -> Result<Ipv4Addr, NodeError> {
        assert_eq!(self.selected, Some(peer));
        assert_eq!(greeting.id, TcpId::Live);
        assert!(!greeting.send_abci);
        if let Some((file, cfg)) = self.replace.take() {
            // Change the source on the first dial, before even a failed
            // handshake can cause the next queue shuffle or root refill.
            file.set(&cfg, 101);
        }
        if self.pending {
            log(self.events, "dial");
            pause(self.events, "state3").await;
        }
        let (tag, rest) = self.plans[self.session].split_first().unwrap();
        self.plans[self.session] = rest;
        let split = u8::from(greeting.broadcast_group == BroadcastGroup::SplitClientBlocks);
        log(
            self.events,
            format!(
                "connect{}.{}.{split}.{}",
                peer.octets()[3],
                chain as u8,
                *tag as char
            ),
        );
        match tag {
            b'f' => Err(NodeError::PeerNoQuorumL1Hash),
            b'm' => Err(NodeError::PeerInconsistentGreeting),
            b's' => Ok(peer),
            _ => unreachable!(),
        }
    }

    async fn discover(&mut self, peer: Ipv4Addr) -> Result<Vec<PeerEntry>, NodeError> {
        assert!(self.selected.is_none());
        if self.pending {
            log(self.events, "query");
            pause(self.events, "state3").await;
        }
        log(self.events, format!("discover{}", peer.octets()[3]));
        self.peers
            .clone()
            .ok_or_else(|| NodeError::GossipRpc("discovery failed".into()))
    }

    fn start_reader(&mut self, peer: Ipv4Addr, stream: Ipv4Addr, sender: NvSender) {
        assert_eq!(self.selected, Some(peer));
        assert_eq!(peer, stream);
        assert!(self.plans[self.session].is_empty());
        log(self.events, format!("live{}", peer.octets()[3]));
        self.session += 1;
        if self.session == self.plans.len() {
            sender
                .send(ReplayPayload::Block {
                    block: Box::new(self.live.block.clone()),
                    attachments: Some(self.live.attachments.clone()),
                })
                .unwrap();
        }
    }
}

fn words(choice: &str) -> std::vec::IntoIter<u64> {
    let half = 1u64 << 63;
    let mut words = vec![
        if choice == "0" || choice == "3" {
            0
        } else {
            half
        };
        32
    ];
    match choice {
        "2" => words[..4].copy_from_slice(&[half / 2, half, 0xaaaa_aaaa_aaaa_aaab, 0]),
        "3" => words[..5].copy_from_slice(&[u64::MAX, 0, half, 0, half / 2]),
        _ => {}
    }
    words.into_iter()
}

#[test]
fn changes_during_search_apply_only_after_session_teardown() {
    let directory = Override::create();
    let live = &bootstrap_fixtures().next().unwrap()[0];
    let state = verifier_state(live.block.header.address);
    let mut refills = REFILLS.lines().skip(1).flat_map(str::split_whitespace);
    let mut count = 0;
    for (index, line) in CASES.lines().skip(1).enumerate() {
        let fields: Vec<_> = line.split('\t').collect();
        let fixed = fields[0] == "1";
        let pending = fields[1] == "1";
        let chain = if fields[2] == "2" {
            Chain::Testnet
        } else {
            Chain::Mainnet
        };
        let mut configs = fields[4].split(',').map(|c| config(c, chain));
        let initial = configs.next().unwrap();
        let mut source = if fixed {
            GossipStartup::Fixed(initial)
        } else {
            directory.set(&initial, 100);
            GossipStartup::resolve(&directory.0, chain, None).unwrap()
        };
        let events = &Log::default();
        let mut io = Network {
            events,
            live,
            plans: fields[5].split(',').map(str::as_bytes).collect(),
            replace: if fixed {
                None
            } else {
                configs.next().map(|c| (&directory, c))
            },
            words: words(fields[3]),
            peers: match fields[6] {
                "-" => None,
                "empty" => Some(vec![]),
                entries => Some(
                    entries
                        .split(',')
                        .map(|e| {
                            let (t, v) = e.split_once(':').unwrap();
                            PeerEntry {
                                ip: ip(t.parse().unwrap()),
                                is_validator: v == "1",
                                value: 0,
                            }
                        })
                        .collect(),
                ),
            },
            selected: None,
            session: 0,
            pending,
        };
        let mut stream = NvStream::new(41);
        // Insert the warning at its #115 event index before removing internal steps.
        let mut trace: Vec<_> = fields[7].split(',').collect();
        let positions = refills.next().unwrap();
        if positions != "-" {
            for position in positions.split(',') {
                trace.insert(number(position), "refill");
            }
        }
        let expected: Vec<_> = trace
            .into_iter()
            .filter(|e| !matches!(*e, "snapshot" | "release" | "cache" | "error" | "end"))
            .collect();
        {
            let mut task = pin!(stream.forward_client_blocks(
                &mut source,
                [3, 11],
                &state,
                &mut io,
                async |_, _, _, _| panic!("no gap"),
                |_, _, _| panic!("execution closed"),
                |delay| async move {
                    let retry = delay == Duration::from_secs(5);
                    if retry {
                        log(events, "retry5.0");
                    } else {
                        assert_eq!(delay, Duration::from_millis(100));
                        log(events, "delay100000000");
                    }
                    if pending {
                        pause(events, if retry { "state3" } else { "state7" }).await;
                    }
                }
            ));
            let mut cx = Cx::from_waker(Waker::noop());
            for _ in expected.iter().filter(|e| e.starts_with("state")) {
                assert!(task.as_mut().poll(&mut cx).is_pending(), "case {index}");
            }
            assert!(
                matches!(
                    task.as_mut().poll(&mut cx),
                    Poll::Ready(Ok(NvWorkerExit::ClientBlockSend))
                ),
                "case {index}"
            );
        }
        assert_eq!(*events.lock().unwrap(), expected, "case {index}");
        assert!(io.selected.is_none());
        assert_eq!(stream.last_send_round(), 41);
        count += 1;
    }
    assert_eq!(count, 404);
    assert!(refills.next().is_none());
}

#[test]
fn empty_snapshot_warns_before_the_bounded_exit_without_starting_a_timer() {
    let live = &bootstrap_fixtures().next().unwrap()[0];
    let state = verifier_state(live.block.header.address);
    let events = &Log::default();
    let mut io = Network {
        events,
        live,
        plans: vec![],
        replace: None,
        words: vec![].into_iter(),
        peers: None,
        selected: None,
        session: 0,
        pending: false,
    };
    // Bypass startup validation to exercise the empty deque on first entry.
    let mut cfg = config("1:1:0", Chain::Testnet);
    cfg.root_node_ips.clear();
    let mut source = GossipStartup::Fixed(cfg);
    let mut stream = NvStream::new(41);
    let mut task = pin!(stream.forward_client_blocks(
        &mut source,
        [3, 11],
        &state,
        &mut io,
        async |_, _, _, _| unreachable!(),
        |_, _, _| unreachable!(),
        |_| std::future::pending::<()>(),
    ));
    assert!(matches!(
        task.as_mut().poll(&mut Cx::from_waker(Waker::noop())),
        Poll::Ready(Ok(NvWorkerExit::EmptySnapshot))
    ));
    assert_eq!(*events.lock().unwrap(), ["refill"]);
}
