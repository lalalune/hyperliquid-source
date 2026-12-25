// SPDX-License-Identifier: MIT
//! Fixture driver. Only the in-memory codecs are called. No socket operations.
use net_utils::{
    ClientBlocksError as Reason, GossipRpcRequest as Request, GossipRpcResponse as Response,
    bincode_fork::{decode_from_slice, encode_to_vec, standard},
    tcp::{read_bincode_frame, read_frame},
};
use std::io::{self, BufRead};
use std::net::Ipv4Addr;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// Independent fixture expectations for synthetic membership, quota and cache cases.
// This is not a test of the runtime's stateful counter or peer membership lookup.
fn expected(ip: Ipv4Addr, fixture: &str, start: u64, end: u64) -> Option<Reason> {
    if fixture != "member" && ip != Ipv4Addr::LOCALHOST && !ip.is_private() {
        Some(Reason::PeerOnlyRequest)
    } else if end < start {
        Some(Reason::InvalidRange {
            start_round: start,
            end_round: end,
        })
    } else if end - start >= 100 {
        Some(Reason::RangeTooLarge)
    } else if fixture == "limited" {
        Some(Reason::RateLimited)
    } else if fixture != "ring" {
        Some(Reason::NoClientBlocks)
    } else if start <= 40 {
        Some(Reason::RoundTooSmall {
            start_round: start,
            first_parent_round: 40,
        })
    } else if end > 42 {
        Some(Reason::RoundTooLarge {
            end_round: end,
            max_round: 42,
        })
    } else {
        None
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let f: Vec<_> = line.split('\t').collect();
        let raw = unhex(f[0]);
        let mut framed = &raw[..];
        let current = read_bincode_frame::<_, Request>(&mut framed, 1000, 1000, Some(1000));
        let Ok((body, _)) = read_frame(&mut raw.as_slice(), 1000, 1000) else {
            assert!(current.is_err());
            println!("-\t-\tframe-error\t-\t-");
            continue;
        };
        let Ok(request) = current else {
            println!("{}\t-\tdecode-error\t-\t-", hex(&body));
            continue;
        };
        let (check, _) =
            decode_from_slice::<Request>(&body, standard().with_limit_bytes(1000)).unwrap();
        assert_eq!(check, request);
        let request_bytes = encode_to_vec(request.clone(), standard()).unwrap();
        let limit = request.response_limit();
        let (outcome, reply) = match request {
            Request::Peers => ("peers-call".to_owned(), "-".to_owned()),
            Request::Status => ("status-copy".to_owned(), "-".to_owned()),
            Request::ClientBlocks {
                start_height,
                end_height,
            } => match expected(f[1].parse().unwrap(), f[2], start_height, end_height) {
                None => ("range-call".to_owned(), "-".to_owned()),
                Some(reason) => {
                    let expected = Response::ClientBlocks(Err(reason));
                    let encoded = encode_to_vec(expected.clone(), standard()).unwrap();
                    let target = unhex(f[3]);
                    let (decoded, consumed) =
                        decode_from_slice::<Response>(&target, standard()).unwrap();
                    assert_eq!(consumed, target.len());
                    assert_eq!(decoded, expected);
                    (format!("reply-{}", encoded[2]), hex(&encoded))
                }
            },
        };
        println!(
            "{}\t{}\t{}\t{}\t{limit}",
            hex(&body),
            hex(&request_bytes),
            outcome,
            reply
        );
    }
}
