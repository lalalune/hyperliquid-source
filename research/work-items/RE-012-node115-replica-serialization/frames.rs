//! Typed inputs for the 88 frozen msgpack-python observations in the
//! RE-012 artifact-and-stream-msg packet. Emit length-prefixed records.
use net_utils::Hardfork;
use node_runtime::stream_msg::{Date, ReplicaBlock, ReplicaMessage, SharedStreamMsg, Time};
use std::io::{self, Write};

#[derive(serde::Serialize)]
#[serde(untagged)]
enum Sample {
    Empty([u8; 0]),
    Named { x: bool },
    Text(&'static str),
}

#[derive(serde::Serialize)]
struct Response {
    ok: bool,
}

fn main() -> io::Result<()> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    let edge = [
        0,
        1,
        127,
        128,
        255,
        256,
        65535,
        65536,
        u32::MAX as u64,
        1 << 32,
        u64::MAX,
    ];
    let digits = [0, 123_000_000, 123_456_000, 123_456_789];
    for (i, &height) in edge.iter().enumerate() {
        let next = |n: usize| edge[(i + n) % edge.len()];
        for (j, count) in [0, 1, 15, 16, 255, 256, 65535, 65536]
            .into_iter()
            .enumerate()
        {
            let record = ReplicaMessage {
                abci_block: ReplicaBlock {
                    time: (
                        Date::new(2024, 60).unwrap(),
                        Time::new(45296, digits[(i + j) % 4]).unwrap(),
                    ),
                    signed_action_bundles: (0..count)
                        .map(|k| match k % 3 {
                            0 => Sample::Empty([]),
                            1 => Sample::Named { x: true },
                            _ => Sample::Text("q"),
                        })
                        .collect(),
                    round: next(1),
                    parent_round: next(2),
                    hardfork: Hardfork {
                        version: next(3),
                        round: next(4),
                    },
                    proposer: std::array::from_fn(|k| (17 * k + i + j) as u8),
                },
                resps: (j % 2 == 1).then_some([Response { ok: true }]),
                height,
            };
            let original = SharedStreamMsg::encode_replica(&record);
            let copy = original.clone();
            assert_eq!(2, original.strong_count());
            assert!(std::ptr::eq(copy.as_bytes(), original.as_bytes()));
            drop(original);
            assert_eq!(1, copy.strong_count());
            let bytes = copy.as_bytes();
            output.write_all(&u32::try_from(bytes.len()).unwrap().to_le_bytes())?;
            output.write_all(bytes)?;
        }
    }
    output.flush()
}
