//! #115 0x50de520 cache bytes and the JSON path through 0x50db530.
use node_runtime::{
    Chain, GossipArtifactIo, GossipArtifactRequest as Request, GossipArtifacts, NodeError,
};
use node115_abci::blake3::blake3_hash;
use std::time::Duration;

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Default)]
struct Cache {
    data: Option<Vec<u8>>,
    response: Option<Vec<u8>>,
    events: Vec<&'static str>,
}

impl GossipArtifactIo for Cache {
    fn read(&mut self, chain: Chain, request: Request) -> Result<Vec<u8>, NodeError> {
        assert_eq!(chain, Chain::Testnet);
        match request {
            Request::Cache => {
                self.events.push("load");
                self.data
                    .clone()
                    .ok_or_else(|| NodeError::Config("missing".into()))
            }
            Request::Active => {
                self.events.push("index");
                Ok(if self.response.is_some() {
                    b"32".to_vec()
                } else {
                    vec![]
                })
            }
            Request::Indexed(32) => {
                self.events.push("download");
                Ok(self.response.take().unwrap())
            }
            _ => unreachable!(),
        }
    }
    fn save(&mut self, _: Chain, json: &str) -> Result<(), NodeError> {
        self.events.push("save");
        self.data = Some(json.as_bytes().to_vec());
        Ok(())
    }
    fn wait(&mut self, _: Duration) {
        panic!("unexpected retry")
    }
    fn warn(&mut self, request: Request, _: &NodeError) {
        assert_eq!(request, Request::Cache);
        self.events.push("miss")
    }
}

#[test]
fn signed_value_survives_pretty_cache_round_trip() {
    let cases =
        include_str!("../../../research/work-items/RE-012-node115-gossip-artifact-cache/cases.tsv");
    let mut count = 0;
    for (i, line) in cases.lines().skip(1).enumerate() {
        let cols: Vec<_> = line.split('\t').collect();
        let mut io = Cache {
            response: Some(bytes(cols[0])),
            ..Default::default()
        };
        let digest = blake3_hash(&bytes(cols[2]));
        assert_eq!(digest.as_slice(), bytes(cols[3]));
        let mut original = None;
        for step in 0..2 {
            let mut trace = cols[4].split(',');
            let artifacts = GossipArtifacts::bootstrap_with(Chain::Testnet, &mut io, |sig, msg| {
                let (row, signer) = trace.next().unwrap().split_once('=').unwrap();
                assert_eq!(sig.to_bytes().as_slice(), bytes(row), "case {i}");
                assert_eq!(*msg, digest, "case {i}");
                (signer != "-").then(|| bytes(signer).try_into().unwrap())
            });
            assert!(trace.next().is_none(), "case {i}");
            let policy = artifacts.snapshot();
            assert_eq!(policy.index, 32);
            let snapshot = (policy.fraction, policy.oqf, policy.signers);
            if step == 0 {
                assert_eq!(io.events, ["load", "miss", "index", "download", "save"]);
                assert_eq!(io.data.as_ref().unwrap(), &bytes(cols[1]), "case {i}");
                original = Some(snapshot);
            } else {
                assert_eq!(io.events, ["load"]);
                assert_eq!(original.as_ref().unwrap(), &snapshot);
            }
            io.events.clear();
        }
        count += 1;
    }
    assert_eq!(count, 136);
}

#[test]
fn truncated_or_invalid_cache_reaches_remote_fallback() {
    let rows =
        include_str!("../../../research/work-items/RE-012-node115-gossip-artifact-cache/reads.tsv");
    let addresses = include_str!(
        "../../../research/work-items/RE-012-node115-gossip-artifact-retry/addresses.tsv"
    );
    let mut total = 0;
    for line in rows.lines().skip(1) {
        let (raw, outcome) = line.split_once('\t').unwrap();
        let mut io = Cache {
            data: Some(bytes(raw)),
            ..Default::default()
        };
        let mut calls = 0;
        let artifacts = GossipArtifacts::bootstrap_with(Chain::Testnet, &mut io, |sig, _| {
            calls += 1;
            let id = sig.to_bytes()[0];
            let prefix = format!("2\t{id}\t");
            addresses.lines().find_map(|s| {
                s.strip_prefix(&prefix)
                    .map(|text| bytes(text).try_into().unwrap())
            })
        });
        let state = artifacts.snapshot();
        if let Ok(index) = outcome.parse::<u64>() {
            assert_eq!(io.events, ["load"]);
            assert_eq!(state.index, index);
        } else {
            assert_eq!(io.events, ["load", "miss", "index"]);
            assert_eq!(state.index, 0);
        }
        assert_eq!(calls == 0, outcome == "cache");
        total += 1;
    }
    assert_eq!(total, 489);
}
