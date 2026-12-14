//! Static #115 acquisition and cache handoff. All IO is synthetic.
use net_utils::WireSignature;
use node_runtime::{
    Chain, GossipArtifact, GossipArtifactIo, GossipArtifactRequest as Request, GossipArtifacts,
    NodeError,
};
use std::{
    cell::RefCell,
    collections::VecDeque,
    panic::{AssertUnwindSafe, catch_unwind},
    time::Duration,
};

const INDEXES: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-artifact-retry/indexes.tsv");
const CASES: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-artifact-retry/lifecycle.tsv");
const ADDRESSES: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-artifact-retry/addresses.tsv");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn signed(index: u64, bad: bool) -> String {
    let a = if bad {
        r#"[["1","2",27]]"#
    } else {
        r#"[["1","2",27],["2","2",27],["3","2",27]]"#
    };
    format!(
        r#"{{"hvs":{{"hyperliquid_index":{index},"c":{{"NodeArtifact":{{"hf":0.375,"vts":{{}},"oqf":0.25}}}}}},"a":{a},"b":[["b","2",27]]}}"#
    )
}

fn signer(chain: Chain, signature: &WireSignature, _digest: &[u8; 32]) -> Option<[u8; 20]> {
    let id = signature.to_bytes()[0];
    let prefix = format!("{}\t{id}\t", if chain == Chain::Mainnet { 3 } else { 2 });
    ADDRESSES.lines().find_map(|line| {
        line.strip_prefix(&prefix)
            .map(|text| unhex(text).try_into().unwrap())
    })
}

struct Source<'a> {
    trace: &'a RefCell<Vec<&'static str>>,
    cache: &'a str,
    fault: &'a str,
    active: VecDeque<Result<Vec<u8>, NodeError>>,
    waits: Vec<u64>,
    requested: Option<u64>,
    download: VecDeque<Result<Vec<u8>, NodeError>>,
}

impl<'a> Source<'a> {
    fn empty(trace: &'a RefCell<Vec<&'static str>>) -> Self {
        Self {
            trace,
            cache: "miss",
            fault: "none",
            active: VecDeque::new(),
            waits: vec![],
            requested: None,
            download: VecDeque::new(),
        }
    }
}

fn error() -> NodeError {
    NodeError::Config("test source".into())
}

impl GossipArtifactIo for Source<'_> {
    fn read(&mut self, _: Chain, request: Request) -> Result<Vec<u8>, NodeError> {
        let mut trace = self.trace.borrow_mut();
        match request {
            Request::Cache => {
                assert_eq!(request.path(), "node_artifact_2.json");
                trace.push("cache");
                if self.cache == "miss" {
                    Err(error())
                } else {
                    Ok(signed(16, self.cache == "bad").into_bytes())
                }
            }
            Request::Active => {
                assert_eq!(request.path(), "node-artifact-2/active");
                trace.push("index");
                self.active
                    .pop_front()
                    .expect("unexpected announcement read")
            }
            Request::Indexed(index) => {
                assert_eq!(request.path(), format!("node-artifact-2/{index}.json"));
                trace.push("download");
                self.requested = Some(index);
                self.download
                    .pop_front()
                    .unwrap_or_else(|| Ok(signed(index, self.fault == "download").into_bytes()))
            }
        }
    }

    fn save(&mut self, _: Chain, json: &str) -> Result<(), NodeError> {
        let index = self.requested.unwrap();
        assert!(json.contains(&format!(r#""hyperliquid_index": {index},"#)));
        assert!(json.ends_with("\n}"));
        self.trace.borrow_mut().push("save");
        if self.fault == "save" {
            Err(error())
        } else {
            Ok(())
        }
    }

    fn warn(&mut self, request: Request, _: &NodeError) {
        self.trace.borrow_mut().push(match request {
            Request::Cache => "warn-cache",
            Request::Active => "warn-index",
            Request::Indexed(_) => "warn-download",
        });
    }

    fn wait(&mut self, duration: Duration) {
        assert_eq!(duration.subsec_nanos(), 0);
        self.waits.push(duration.as_secs());
        if duration.as_secs() == 5 {
            self.trace.borrow_mut().push("sleep");
        }
    }
}

#[test]
fn retries_stop_before_index_parsing() {
    let mut count = 0;
    for line in INDEXES.lines().skip(1) {
        let cols: Vec<_> = line.split('\t').collect();
        let active = cols[0]
            .split(',')
            .map(|attempt| {
                let (status, data) = attempt.split_once('=').unwrap();
                if status == "0" {
                    Ok(unhex(data))
                } else {
                    Err(error())
                }
            })
            .collect();
        let trace = RefCell::default();
        let mut io = Source {
            active,
            ..Source::empty(&trace)
        };
        let state = GossipArtifacts::bootstrap_with(Chain::Testnet, &mut io, |s, m| {
            signer(Chain::Testnet, s, m)
        });
        let expected: Option<u64> = cols[2].parse().ok();
        assert_eq!(io.requested, expected, "{line}");
        assert!(io.active.is_empty(), "{line}");
        assert_eq!(state.snapshot().index, expected.unwrap_or_default());
        assert_eq!(state.snapshot().oqf.is_some(), expected.is_some());
        let waits: Vec<u64> = cols[1].split(',').filter_map(|n| n.parse().ok()).collect();
        assert_eq!(io.waits, waits, "{line}");
        count += 1;
    }
    assert_eq!(count, 1401);
}

#[test]
fn startup_and_poll_failures_preserve_the_observed_policy() {
    let mut count = 0;
    for line in CASES.lines().skip(1) {
        let cols: Vec<_> = line.split('\t').collect();
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet]
            [cols[0].parse::<usize>().unwrap()];
        let trace = RefCell::default();
        let current = cols[1].parse::<u64>().ok();
        let index = cols[2].parse::<u64>().unwrap();
        let active = if cols[3] == "index" {
            b"invalid".to_vec()
        } else {
            cols[2].as_bytes().to_vec()
        };
        let mut io = Source {
            cache: cols[1],
            fault: cols[3],
            active: [Ok(active)].into(),
            ..Source::empty(&trace)
        };
        let recover = |sig: &WireSignature, digest: &[u8; 32]| {
            let mut events = trace.borrow_mut();
            if events.last() == Some(&"cache") {
                events.push("verify");
            }
            signer(chain, sig, digest)
        };
        let prior = current.map(|n| {
            GossipArtifacts::load(chain, |_| {
                Ok(GossipArtifact {
                    index: n,
                    fraction: 0.625,
                    ..Default::default()
                })
            })
            .unwrap()
        });
        let result = catch_unwind(AssertUnwindSafe(|| {
            if let Some(prior) = prior.as_ref() {
                if prior.poll_once_with(&mut io, recover) {
                    "updated".into()
                } else {
                    "kept".into()
                }
            } else {
                let state = GossipArtifacts::bootstrap_with(chain, &mut io, recover).snapshot();
                if state.oqf.is_none() {
                    assert_eq!((state.index, state.fraction), (0, 0.0));
                    String::from("empty")
                } else {
                    assert_eq!((state.fraction, state.oqf), (0.375, Some(0.25)));
                    state.index.to_string()
                }
            }
        }));
        let actual = result.unwrap_or_else(|panic| {
            assert_eq!(io.fault, "save");
            assert!(panic.downcast_ref::<String>().unwrap().contains("unwrap"));
            trace.borrow_mut().push("panic");
            String::from("panic")
        });
        assert_eq!(actual, cols[4], "{line}");
        if let Some(prior) = prior {
            let state = prior.snapshot();
            let expected = if actual == "updated" {
                (index, 0.375)
            } else {
                (current.unwrap(), 0.625)
            };
            assert_eq!((state.index, state.fraction), expected);
        }
        // The caller drives the thread. Its start is outside the IO trait.
        assert_eq!(
            trace.borrow().join(","),
            cols[5].strip_suffix(",spawn").unwrap_or(cols[5]),
            "{line}"
        );
        count += 1;
    }
    assert_eq!(count, 584);
}

#[test]
fn a_malformed_signed_reply_ends_the_current_poll() {
    let trace = RefCell::default();
    let mut io = Source {
        active: [Ok(b"32".to_vec()), Ok(b"32".to_vec())].into(),
        download: [
            Err(error()),
            Ok(vec![0xff]),
            Ok(signed(31, false).into_bytes()),
            Ok(format!(" \n{}\t", signed(32, false)).into_bytes()),
        ]
        .into(),
        ..Source::empty(&trace)
    };
    let state = GossipArtifacts::load(Chain::Testnet, |_| Ok(GossipArtifact::default())).unwrap();
    let recover = |s: &WireSignature, d: &[u8; 32]| signer(Chain::Testnet, s, d);
    assert!(!state.poll_once_with(&mut io, recover));
    assert_eq!(io.waits, [1, 3, 5]);
    assert_eq!(state.snapshot().index, 0);
    assert!(state.poll_once_with(&mut io, recover));
    assert_eq!(state.snapshot().index, 32);
    assert_eq!(io.waits, [1, 3, 5, 5]);
    assert_eq!(
        trace.borrow().join(","),
        "index,download,download,download,warn-download,sleep,index,download,save,sleep"
    );
}
