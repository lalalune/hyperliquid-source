//! Join the actual replay worker and serializers at the #115 converter.
use super::*;
use node_runtime::{peer_sync::SignedActionBundle, stream_msg::ReplicaMessage};
use node115_nested_certificate_decision::recover::Secp256k1;
use serde::Serialize;
use std::{cell::RefCell, collections::VecDeque};

const RECORDS: &str = include_str!(
    "../../../../research/work-items/RE-012-node115-gossip-replay-bundles/writer.jsonl"
);
const HASHED: &str = include_str!(
    "../../../../research/work-items/RE-012-node115-gossip-replica-subscribers/hashed.hex"
);

fn bytes(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Action {
    Noop,
}

type Bundle = SignedActionBundle<Action>;

struct Curve(RefCell<VecDeque<String>>);
impl Secp256k1 for Curve {
    fn recover(&self, r: &[u8; 32], s: &[u8; 32], id: u8, digest: &[u8; 32]) -> Option<[u8; 64]> {
        let raw = bytes(&self.0.borrow_mut().pop_front().unwrap());
        assert_eq!(
            (&raw[..32], &raw[32..64], raw[64], &raw[65..]),
            (&r[..], &s[..], id, &digest[..])
        );
        (r[0] != 255).then_some([r[0] ^ 9; 64])
    }
}

#[derive(Deserialize)]
struct Case(
    Vec<(String, String)>,
    Vec<u16>,
    VecDeque<String>,
    String,
    String,
);

struct Writer {
    height: u64,
    hash: Option<[u8; 32]>,
    curve: Curve,
    tags: VecDeque<u16>,
    field: String,
    message: Vec<u8>,
    retained: usize,
    published: bool,
}

impl ReplayDriver for Writer {
    type Bundle = Bundle;
    type Responses = ();

    fn relay(&mut self, p: &ReplayPayload) -> Result<(), ReplayEncodeError> {
        let ReplayPayload::Block {
            attachments: Some(rows),
            ..
        } = p
        else {
            panic!()
        };
        assert_eq!(rows.len(), self.tags.len());
        Ok(())
    }
    fn decode_bundle(&mut self, raw: &[u8]) -> Option<Bundle> {
        let result = Bundle::decode(raw, &self.curve, |kind, body| {
            assert_eq!(kind, 0);
            rmp_serde::from_slice(body).ok()
        });
        assert_eq!(result.is_some(), self.tags.pop_front().unwrap() == 0x1a2);
        if let Some(bundle) = &result {
            assert_eq!(
                bundle.broadcaster_nonce,
                u64::from_be_bytes(raw[raw.len() - 73..raw.len() - 65].try_into().unwrap())
            );
        }
        result
    }
    fn begin_block(&mut self) {
        assert!(self.tags.is_empty() && self.curve.0.borrow().is_empty());
    }
    fn apply(&mut self, b: &ConvertedBlock<Bundle>) -> AppliedBlock<()> {
        assert_eq!(b.signed_action_bundles.len(), self.retained);
        AppliedBlock {
            height: self.height,
            responses: (),
            pause: false,
            timing: AbciTimingInput {
                height: self.height,
                hardfork_version: 11,
                evm_block_num: 0,
                block_time: NaiveDateTime::MIN,
            },
        }
    }
    fn send_execution_state(&mut self) {}
    fn fingerprint(&mut self, _: &()) -> [u8; 32] {
        self.hash.unwrap()
    }
    fn publish_replica(&mut self, b: &ConvertedBlock<Bundle>, height: u64, hash: Option<[u8; 32]>) {
        assert_eq!((height, hash), (self.height, self.hash));
        let mut subscribers = ReplayConnections::default();
        subscribers.register(7, Ipv4Addr::LOCALHOST, BroadcastGroup::Default, 0);
        subscribers.publish_replica(
            b,
            height,
            hash,
            || NaiveDateTime::MIN,
            || panic!(),
            |id, (_, wire)| {
                assert_eq!(id, 7);
                assert_eq!(wire.as_bytes(), self.message);
                self.published = true;
                true
            },
        );
    }
    fn archive(&mut self, b: &ConvertedBlock<Bundle>, _: u64, r: ArchiveResponses<'_, ()>) {
        assert!(self.published);
        assert_eq!(
            r,
            self.hash
                .map_or(ArchiveResponses::Absent, ArchiveResponses::Hash)
        );
        let field = serde_json::to_string(&b.signed_action_bundles).unwrap();
        assert_eq!(format!("\"signed_action_bundles\":{field}"), self.field);
    }
    fn finish_block(&mut self, _: AbciTimingInput) {}
    fn send_slow(&mut self, b: ConvertedBlock<Bundle>) -> bool {
        if self.hash.is_some() {
            assert_eq!(b.signed_action_bundles.len(), self.retained);
            return true;
        }
        // Compare the owned record after the worker has finished borrowing it.
        let bytes = SharedStreamMsg::encode_replica(&ReplicaMessage {
            abci_block: b,
            resps: None::<()>,
            height: 123,
        });
        assert_eq!(bytes.as_bytes(), self.message);
        true
    }
    fn wait(&mut self, _: Duration) {
        panic!()
    }
}

#[test]
fn original_keys_recovered_broadcasters_and_named_replica_records() {
    assert_eq!(RECORDS.lines().count(), HASHED.lines().count());
    for height in [121, 123] {
        let mut counts = (0, 0, 0);
        for (i, (line, hashed)) in RECORDS.lines().zip(HASHED.lines()).enumerate() {
            let Case(inputs, tags, calls, field, wire) = serde_json::from_str(line).unwrap();
            let mut c = client(&Source(0, 100, 0, vec![]), 0);
            c.block.header.timestamp = admit_timestamp(0, 0).unwrap();
            c.block.header.address = std::array::from_fn(|i| i as u8);
            c.attachments = inputs
                .into_iter()
                .map(|(key, raw)| Attachment {
                    hash: bytes(&key).try_into().unwrap(),
                    bytes: bytes(&raw),
                })
                .collect();
            let retained = tags.iter().filter(|&&v| v == 0x1a2).count();
            counts.0 += 1;
            counts.1 += tags.len();
            counts.2 += retained;
            let mut driver = Writer {
                height,
                hash: (height == 121)
                    .then(|| std::array::from_fn(|j| if j == 0 { i as u8 } else { j as u8 })),
                curve: Curve(RefCell::new(calls)),
                tags: tags.into(),
                field,
                message: bytes(if height == 121 { hashed } else { &wire }),
                retained,
                published: false,
            };
            let mut rpc = GossipRpc::default();
            assert_eq!(
                ReplayWorker::new(100, false).receive(
                    ReplayInput::Block(Box::new(c)),
                    &mut rpc,
                    &mut driver
                ),
                Ok(ReplayStep::Applied { height })
            );
            assert!(driver.published);
        }
        assert_eq!(counts, (43, 147, 119));
    }
}
