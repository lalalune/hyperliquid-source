//! RE-012 #11360: the messages of one live connection against interpreted #115 readers and writers.
//! Rows come from research/work-items/RE-012-i11360-live-connection-wire, and the longer
//! certificates and block times from RE-012-i11360-stream-certificates-and-times.
use bincode_fork::{
    AllowedEnumVariants, Decode, DecodeError, DecoderImpl, SliceReader, de, encode_to_vec, standard,
};
use net_utils::{
    AbciStreamGreeting, GossipRpcRequest,
    gossip::{BroadcastGroup, TcpGreeting},
    tcp::{encode_frame, read_frame},
};
use node_runtime::{
    gossip_rpc::{decode_client_blocks, wire::ReplayPayload},
    peer_sync::NvWireMessage,
};
use node115_replay_wire_encoder::{encode_client_blocks, encode_replay_payload};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-i11360-live-connection-wire/vectors.tsv");
const LONG_VECTORS: &str = include_str!(
    "../../../research/work-items/RE-012-i11360-stream-certificates-and-times/vectors.tsv"
);
const TRANSCRIPT: &str =
    include_str!("../../../research/work-items/RE-012-i11360-live-connection-wire/transcript.tsv");

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn diagnostic(error: &DecodeError) -> String {
    match error {
        DecodeError::UnexpectedEnd { additional } => format!("short:{additional}"),
        DecodeError::InvalidBytesLength => "bytes".into(),
        DecodeError::LimitExceeded => "limit".into(),
        DecodeError::InvalidIntegerType { expected, found } => {
            format!("integer:{}:{}", expected.as_raw(), found.as_raw())
        }
        DecodeError::UnexpectedVariant {
            type_name,
            found,
            allowed: AllowedEnumVariants::Range { min, max },
        } => format!("variant:{found}:{min}:{max}:{type_name}"),
        DecodeError::InvalidBooleanValue(found) => format!("bool:{found}"),
        DecodeError::OtherString(text) => format!("text:{text}"),
        other => panic!("unexpected diagnostic {other:?}"),
    }
}

/// Outcome of one reader: charged budget, unread bytes, result text and re-encoded value.
type Seen = (u64, usize, String, Option<Vec<u8>>);

fn read<T: Decode>(input: &[u8], limit: u64, show: impl Fn(T) -> (String, Vec<u8>)) -> Seen {
    let mut decoder = DecoderImpl::new(SliceReader::new(input), standard().with_limit_bytes(limit));
    let result = T::decode(&mut decoder);
    let (charged, left) = (decoder.bytes_read(), decoder.reader().remaining().len());
    match result {
        Ok(value) => {
            let (text, wire) = show(value);
            (charged, left, text, Some(wire))
        }
        Err(error) => (charged, left, diagnostic(&error), None),
    }
}

fn greeting(value: TcpGreeting) -> (String, Vec<u8>) {
    let group = u8::from(value.broadcast_group == BroadcastGroup::SplitClientBlocks);
    (
        format!("{}:{group}", u8::from(value.send_abci)),
        encode_to_vec(value, standard()).unwrap(),
    )
}

fn request(value: GossipRpcRequest) -> (String, Vec<u8>) {
    let text = match value {
        GossipRpcRequest::ClientBlocks {
            start_height,
            end_height,
        } => format!("blocks:{start_height}:{end_height}"),
        GossipRpcRequest::Peers => "peers".into(),
        GossipRpcRequest::Status => "status".into(),
    };
    (text, encode_to_vec(value, standard()).unwrap())
}

fn stream(NvWireMessage(value): NvWireMessage) -> (String, Vec<u8>) {
    let text = match &value {
        ReplayPayload::Tx(bytes) => format!("tx:{}", bytes.len()),
        ReplayPayload::Block { attachments, .. } => match attachments {
            None => "block:-".into(),
            Some(rows) => format!("block:{}", rows.len()),
        },
    };
    (text, encode_replay_payload(&value).unwrap())
}

#[test]
fn readers_and_writers_match_interpreted_node() {
    assert_eq!(compare(VECTORS), [18, 31, 54]);
}

#[test]
fn long_certificates_and_block_times_match_interpreted_node() {
    assert_eq!(compare(LONG_VECTORS), [0, 0, 79]);
}

/// Compare every row, and count them by message.
fn compare(vectors: &str) -> [usize; 3] {
    let mut counts = [0; 3];
    let mut failures = Vec::new();
    for row in vectors.lines().skip(1) {
        let cols: Vec<_> = row.split('\t').collect();
        let [message, case, input, limit, charged, left, result, encoded] = cols[..] else {
            panic!("bad row {row}");
        };
        let body = unhex(input);
        let limit = limit.parse().unwrap();
        let (index, seen) = match message {
            "greeting" => (0, read(&body, limit, greeting)),
            "request" => (1, read(&body, limit, request)),
            "stream" => (2, read(&body, limit, stream)),
            other => panic!("{other}"),
        };
        counts[index] += 1;
        let wire = match encoded {
            "-" => None,
            "=" => Some(body.clone()),
            hex => Some(unhex(hex)),
        };
        let expected = (
            charged.parse().unwrap(),
            left.parse().unwrap(),
            result.to_string(),
            wire,
        );
        if seen != expected {
            failures.push(format!("{message} {case}"));
        }
        // The structural reader keeps wire order; its budget and diagnostics are the same.
        if message == "stream" {
            let raw = read(&body, limit, |value: de::ReplayWire| {
                let text = match &value {
                    de::ReplayWire::Tx(bytes) => format!("tx:{}", bytes.len()),
                    de::ReplayWire::Block { attachments, .. } => attachments
                        .as_ref()
                        .map_or("block:-".into(), |rows| format!("block:{}", rows.len())),
                };
                (text, Vec::new())
            });
            if (raw.0, raw.1, &raw.2) != (expected.0, expected.1, &expected.2) {
                failures.push(format!("structural {case}"));
            }
        }
    }
    assert_eq!(failures, Vec::<String>::new());
    counts
}

#[test]
fn one_connection_uses_the_same_frames() {
    let mut steps = 0;
    for row in TRANSCRIPT.lines().skip(1) {
        let cols: Vec<_> = row.split('\t').collect();
        let [step, _, port, message, _, _, limit, frame, body, shown] = cols[..] else {
            panic!("bad row {row}");
        };
        let (frame, body) = (unhex(frame), unhex(body));
        let limit: u64 = limit.parse().unwrap();
        let (payload, _) = read_frame(&mut &frame[..], limit, limit).unwrap();
        assert_eq!(payload, body, "{step}");
        let (text, wire) = match message {
            "greeting" => greeting(TcpGreeting::decode(&mut decoder(&body, limit)).unwrap()),
            "live" => {
                let value = AbciStreamGreeting::decode(&mut decoder(&body, limit)).unwrap();
                assert_eq!(value, AbciStreamGreeting::Kind3);
                ("live".into(), encode_to_vec(value, standard()).unwrap())
            }
            "request" => request(GossipRpcRequest::decode(&mut decoder(&body, limit)).unwrap()),
            "reply" => {
                let clients = decode_client_blocks(&body, limit).unwrap().unwrap();
                let rows: Vec<_> = clients.iter().collect();
                (
                    format!("clients:{}", rows.len()),
                    encode_client_blocks(&rows).unwrap(),
                )
            }
            _ => stream(NvWireMessage::decode(&mut decoder(&body, limit)).unwrap()),
        };
        assert_eq!((text.as_str(), &wire), (shown, &body), "{step}");
        let (sent, _) = encode_frame(&wire, port.parse().unwrap()).unwrap();
        assert_eq!(sent, frame, "{step}");
        steps += 1;
    }
    assert_eq!(steps, 7);
}

fn decoder(body: &[u8], limit: u64) -> DecoderImpl<SliceReader<'_>> {
    DecoderImpl::new(SliceReader::new(body), standard().with_limit_bytes(limit))
}
