//! Feed local selection outcomes through the net-utils requester.
use net_utils::tcp::ask_peer::PeerReply;
use net_utils::tcp::peer_response::{
    requester_record, requester_result, RequesterRecord, VerifiedPayload, MAX_PEER_PAYLOADS,
};
use std::io::{self, BufRead, Write};

fn items(n: usize, recorded: bool) -> Vec<VerifiedPayload<usize, ()>> {
    assert!(n <= MAX_PEER_PAYLOADS);
    (1..=n)
        .map(|index| {
            let hash = if recorded {
                [u8::try_from(index).unwrap(); 32]
            } else {
                let bytes = (index as u64).to_le_bytes();
                std::array::from_fn(|i| bytes[i % 8])
            };
            VerifiedPayload {
                payload: index,
                txs: vec![],
                hash,
            }
        })
        .collect()
}

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for row in io::stdin().lock().lines() {
        let text = row?;
        let selected = match text.as_str() {
            "no_peer" => None,
            "error:0x11" => Some(Err(PeerReply::Undecoded)),
            "error:0x13" => Some(Err(PeerReply::Error("RPC request error: x".into()))),
            "error:0x14" => Some(Err(PeerReply::Unconverted)),
            input => {
                let (kind, len) = input.split_once(':').unwrap();
                assert!(matches!(kind, "response" | "length"));
                Some(Ok((items(len.parse().unwrap(), kind == "response"), ())))
            }
        };
        let result = requester_result(selected);
        match requester_record(&result) {
            RequesterRecord::NoPeerResponse => out.write_all(&[2])?,
            RequesterRecord::Response { len, last } => {
                out.write_all(&[u8::from(last.is_some())])?;
                out.write_all(&(len as u64).to_le_bytes())?;
                if let Some(hash) = last {
                    out.write_all(hash)?;
                }
            }
        }
    }
    Ok(())
}
