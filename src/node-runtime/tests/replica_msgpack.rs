use node_runtime::stream_msg::{Date, Time};
use node_runtime::{ReplicaStreamRecord, SharedStreamMsg};

#[test]
fn emits_named_replica_envelope_and_shares_the_encoded_buffer() {
    let record = ReplicaStreamRecord {
        date: Date::new(2024, 60).unwrap(),
        time: Time::new(0, 0).unwrap(),
        encoded_bundles: &[&[1], &[0x81, 0xa1, b'x', 0xc2]],
        round: 128,
        parent_round: 127,
        hardfork_version: 1,
        hardfork_round: 0,
        proposer: [0xac; 20],
        encoded_responses: None,
        height: 65_536,
    };
    let message = SharedStreamMsg::from_replica_record(&record).unwrap();
    let block: &[&[u8]] = &[
        b"\x83\xaaabci_block\x86\xa4time\xb32024-02-29T00:00:00",
        b"\xb5signed_action_bundles\x92\x01\x81\xa1x\xc2",
        b"\xa5round\xcc\x80\xacparent_round\x7f",
        b"\xa8hardfork\x82\xa7version\x01\xa5round\x00",
        b"\xa8proposer\xd9\x2a0xacacacacacacacacacacacacacacacacacacacac",
        b"\xa5resps",
    ];
    let mut expected = block.concat();
    expected.extend_from_slice(b"\xc0\xa6height\xce\x00\x01\x00\x00");
    assert_eq!(message.as_bytes(), expected);
    let shared = message.clone();
    assert_eq!(message.strong_count(), 2);
    assert!(std::ptr::eq(message.as_bytes(), shared.as_bytes()));

    let present = ReplicaStreamRecord {
        encoded_responses: Some(b"\x91\xa2ok"),
        ..record
    };
    let mut expected = block.concat();
    expected.extend_from_slice(b"\x91\xa2ok\xa6height\xce\x00\x01\x00\x00");
    let message = SharedStreamMsg::from_replica_record(&present).unwrap();
    assert_eq!(message.as_bytes(), expected);
}

fn typed<B, R>(
    bundles: Vec<B>,
    resps: Option<R>,
) -> node_runtime::stream_msg::ReplicaMessage<B, R> {
    use node_runtime::stream_msg::{ReplicaBlock, ReplicaMessage};
    ReplicaMessage {
        abci_block: ReplicaBlock {
            time: (Date::new(2024, 60).unwrap(), Time::new(0, 0).unwrap()),
            signed_action_bundles: bundles,
            round: 128,
            parent_round: 127,
            hardfork: net_utils::Hardfork {
                version: 1,
                round: 0,
            },
            proposer: [0xac; 20],
        },
        resps,
        height: 65_536,
    }
}

#[test]
fn typed_record_preserves_nested_names_nil_and_shared_storage() {
    #[derive(serde::Serialize)]
    struct Bundle {
        x: bool,
    }
    for present in [false, true] {
        let record = typed(vec![Bundle { x: false }], present.then_some(["ok"]));
        let encoded = SharedStreamMsg::encode_replica(&record);
        let raw = ReplicaStreamRecord {
            date: record.abci_block.time.0,
            time: record.abci_block.time.1,
            encoded_bundles: &[b"\x81\xa1x\xc2"],
            round: 128,
            parent_round: 127,
            hardfork_version: 1,
            hardfork_round: 0,
            proposer: [0xac; 20],
            encoded_responses: present.then_some(b"\x91\xa2ok"),
            height: 65_536,
        };
        assert_eq!(encoded, SharedStreamMsg::from_replica_record(&raw).unwrap());
        assert_eq!(encoded.strong_count(), 1);
        let copy = encoded.clone();
        assert!(std::ptr::eq(copy.as_bytes(), encoded.as_bytes()));
        assert_eq!(encoded.strong_count(), 2);
        drop(encoded);
        assert_eq!(copy.strong_count(), 1);
    }
}

#[test]
fn failed_bundle_or_response_panics_without_publishing_a_partial_record() {
    use serde::ser::{Error, Serialize, SerializeSeq, Serializer};
    struct Interrupted;
    impl Serialize for Interrupted {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(Some(2))?;
            seq.serialize_element(&42u8)?;
            Err(S::Error::custom("interrupted nested value"))
        }
    }
    for bundle_error in [false, true] {
        let record = typed(
            if bundle_error {
                vec![Interrupted]
            } else {
                vec![]
            },
            (!bundle_error).then_some(Interrupted),
        );
        let result = std::panic::catch_unwind(|| SharedStreamMsg::encode_replica(&record));
        let panic = result.unwrap_err();
        let diagnostic = panic.downcast_ref::<String>().unwrap();
        assert_eq!(
            diagnostic,
            "called `Result::unwrap()` on an `Err` value: Syntax(\"interrupted nested value\")"
        );
    }
}
