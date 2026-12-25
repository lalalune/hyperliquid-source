//! #115 gossip snapshot continuation. The storage callback supplies the
//! inclusive iterator at 0x2b202ab, or the initial scan at 0x2b203b3.

use std::net::IpAddr;

use bincode_fork::ByteVec;
use net_utils::{EvmKvsMsg, FramedTcpStream};

use super::{GossipListener, GossipNext, GossipSession};
use crate::NodeError;

type Row = (ByteVec, ByteVec);

const LARGE_KV: u64 = 1_000_000;
const PAGE_LIMIT: u64 = 2_000_000;
const READ_LIMIT: u64 = 4_000_000;
const SNAPSHOT_LIMIT: u64 = 100_000_000_000;

/// 0x2b206ac..0x2b206d1 charges two boxed byte slices per pair.
/// The wire varints are independent of the in-memory descriptor size.
fn charge(key: u64, value: u64) -> u64 {
    key.saturating_add(32).saturating_add(value)
}

fn received_charge(mut total: u64, rows: &[Row]) -> Result<u64, NodeError> {
    if rows.is_empty() {
        return Err(NodeError::EvmKvsRead("empty kv batch".into()));
    }
    for (key, value) in rows {
        total = total.saturating_add(charge(key.0.len() as u64, value.0.len() as u64));
    }
    // 0x2adb117..0x2adb121 admits (total >> 11) <= 48_828_124.
    if total >= SNAPSHOT_LIMIT {
        return Err(NodeError::EvmKvsRead("RocksDb too large".into()));
    }
    Ok(total)
}

/// Read a snapshot from the current stream, submitting one ordered batch
/// per nonempty frame. Earlier successful batches remain submitted if a
/// later frame fails. Only Done returns the total charged bytes. The caller
/// owns checkpoint initialization and finalization and retains the stream.
pub fn recv_evm_kvs_pages(
    stream: &mut FramedTcpStream,
    submit: impl FnMut(Vec<(ByteVec, ByteVec)>) -> Result<(), String>,
) -> Result<u64, NodeError> {
    receive_pages(
        |limit| stream.recv_limited_bincode(limit).map_err(|e| e.to_string()),
        submit,
    )
}

pub(super) fn receive_pages(
    mut read: impl FnMut(u64) -> Result<EvmKvsMsg, String>,
    mut submit: impl FnMut(Vec<Row>) -> Result<(), String>,
) -> Result<u64, NodeError> {
    let mut total = 0;
    loop {
        let msg = read(READ_LIMIT).map_err(NodeError::EvmKvsRead)?;
        match msg {
            EvmKvsMsg::Done => return Ok(total),
            EvmKvsMsg::Batch(rows) => {
                total = received_charge(total, &rows)?;
                submit(rows).map_err(NodeError::EvmKvsRead)?;
            }
        }
    }
}

fn page(
    resume: Option<&[u8]>,
    rows: impl IntoIterator<Item = Result<Row, String>>,
    large_kv: &mut impl FnMut(u64),
) -> Result<Vec<Row>, NodeError> {
    let mut iter = rows.into_iter();
    if let Some(previous) = resume {
        match iter.next().transpose().map_err(NodeError::EvmKvsWrite)? {
            None => return Ok(Vec::new()),
            Some((key, _)) if key.0 != previous => {
                return Err(NodeError::EvmKvsWrite("rocksdb bug".into()));
            }
            Some(_) => {}
        }
    }

    let mut accepted = Vec::new();
    let mut used = 0;
    for item in iter {
        let (key, value) = item.map_err(NodeError::EvmKvsWrite)?;
        let bytes = charge(key.0.len() as u64, value.0.len() as u64);
        if bytes > LARGE_KV {
            large_kv(bytes);
        }
        // At 0x2b207aa a single oversized row invalidates the whole page.
        // A cumulative miss at 0x2b207ba returns the prefix, so the next
        // scan will see the same candidate again.
        if bytes > PAGE_LIMIT {
            return Err(NodeError::EvmKvsWrite("kv larger than batch limit".into()));
        }
        used += bytes;
        if used > PAGE_LIMIT {
            break;
        }
        accepted.push((key, value));
    }
    Ok(accepted)
}

fn send_pages<I>(
    mut scan: impl FnMut(Option<&[u8]>) -> I,
    mut large_kv: impl FnMut(u64),
    mut send: impl FnMut(EvmKvsMsg) -> Result<(), NodeError>,
) -> Result<(), NodeError>
where
    I: IntoIterator<Item = Result<Row, String>>,
{
    let mut resume: Option<Vec<u8>> = None;
    loop {
        let batch = page(resume.as_deref(), scan(resume.as_deref()), &mut large_kv)?;
        let Some((key, _)) = batch.last() else {
            return send(EvmKvsMsg::Done);
        };
        // Preserve Some(empty) for a zero-length key at 0x2ae2ea9.
        resume = Some(key.0.clone());
        send(EvmKvsMsg::Batch(batch))?;
    }
}

impl GossipListener<'_> {
    /// Continue the session on the same listener and admitted stream. Open
    /// the state once. Each scan must start at the first key >= the supplied
    /// key, in the same snapshot and storage order. None starts at the head.
    /// The diagnostic callback receives the charged bytes of each large row.
    /// On Close or error the caller drops the stream. The registered claim
    /// is released here. A live-only greeting passes through unchanged.
    pub fn finish_gossip_snapshot<Scan, I>(
        &mut self,
        stream: &mut FramedTcpStream,
        mut session: GossipSession,
        open: impl FnOnce(&str) -> Result<Scan, String>,
        large_kv: impl FnMut(u64),
    ) -> Result<GossipSession, NodeError>
    where
        Scan: FnMut(Option<&[u8]>) -> I,
        I: IntoIterator<Item = Result<Row, String>>,
    {
        let GossipNext::SendEvmKvs {
            source,
            close_after,
        } = &session.next
        else {
            return Ok(session);
        };
        let result = open(&source.evm_state_path())
            .map_err(NodeError::EvmKvsWrite)
            .and_then(|scan| {
                send_pages(scan, large_kv, |msg| {
                    stream
                        .send_bincode(msg)
                        .map_err(|e| NodeError::EvmKvsWrite(e.to_string()))
                })
            });
        if (result.is_err() || *close_after)
            && let IpAddr::V4(ip) = stream.peer_addr().ip()
        {
            // Both registered listeners hold a claim; the shared variant
            // must release it too, not just the exclusive registry.
            self.registry(|connections, _| connections.disconnect(ip));
        }
        result?;
        session.next = if *close_after {
            GossipNext::Close
        } else {
            GossipNext::Stream
        };
        Ok(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: &[u8], size: usize) -> Result<Row, String> {
        Ok((
            ByteVec(key.to_vec()),
            ByteVec(vec![0x5a; size - key.len() - 32]),
        ))
    }

    #[test]
    fn size_saturates_and_diagnostics_precede_both_rejections() {
        assert_eq!(charge(u64::MAX - 31, 0), u64::MAX);
        assert_eq!(charge(0, u64::MAX - 31), u64::MAX);
        assert_eq!(charge(u64::MAX - 33, 0), u64::MAX - 1);
        let mut warned = Vec::new();
        for n in [
            999_999, 1_000_000, 1_000_001, 1_999_999, 2_000_000, 2_000_001,
        ] {
            let result = page(None, [row(b"x", n)], &mut |bytes| warned.push(bytes));
            if n == 2_000_001 {
                assert_eq!(
                    result,
                    Err(NodeError::EvmKvsWrite("kv larger than batch limit".into()))
                );
            } else {
                assert_eq!(result.unwrap().len(), 1);
            }
        }
        assert_eq!(warned, [1_000_001, 1_999_999, 2_000_000, 2_000_001]);
    }

    #[test]
    fn receive_total_includes_both_lengths_and_descriptors_before_submission() {
        let rows = [row(b"a", 33).unwrap(), row(b"b", 35).unwrap()];
        let max = 48_828_125u64 << 11;
        assert_eq!(received_charge(max - 69, &rows), Ok(max - 1));
        for start in [max - 68, max - 67, u64::MAX - 32] {
            assert_eq!(
                received_charge(start, &rows),
                Err(NodeError::EvmKvsRead("RocksDb too large".into()))
            );
        }
        assert_eq!(
            received_charge(max, &[]),
            Err(NodeError::EvmKvsRead("empty kv batch".into()))
        );
    }

    #[test]
    fn cumulative_miss_rescans_inclusively_and_empty_key_is_a_real_cursor() {
        let mut scans = Vec::new();
        let mut warnings = Vec::new();
        let mut frames = Vec::new();
        send_pages(
            |key| {
                scans.push(key.map(<[u8]>::to_vec));
                match key {
                    None => vec![row(b"", 1_000_000), row(b"b", 1_000_001)],
                    Some(b"") => vec![
                        row(b"", 1_000_000),
                        row(b"b", 1_000_001),
                        row(b"c", 999_999),
                    ],
                    Some(b"c") => vec![row(b"c", 999_999)],
                    _ => panic!(),
                }
            },
            |n| warnings.push(n),
            |msg| {
                match msg {
                    EvmKvsMsg::Batch(rows) => {
                        frames.push(rows.into_iter().map(|(k, _)| k.0).collect::<Vec<_>>())
                    }
                    EvmKvsMsg::Done => frames.push(vec![]),
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(scans, [None, Some(vec![]), Some(vec![b'c'])]);
        assert_eq!(warnings, [1_000_001; 2]);
        assert_eq!(frames, [vec![vec![]], vec![vec![b'b'], vec![b'c']], vec![]]);
    }

    #[test]
    fn initial_iterator_result_can_be_eof_error_or_mismatch() {
        let mut quiet = |_| panic!();
        assert_eq!(page(Some(b"x"), [], &mut quiet), Ok(vec![]));
        assert_eq!(
            page(Some(b"x"), [Err("read".into())], &mut quiet),
            Err(NodeError::EvmKvsWrite("read".into()))
        );
        for key in [&b"y"[..], b"xx", b""] {
            assert_eq!(
                page(Some(b"x"), [row(key, 64)], &mut quiet),
                Err(NodeError::EvmKvsWrite("rocksdb bug".into()))
            );
        }
        assert_eq!(
            page(
                Some(b"x"),
                [row(b"x", 2_000_001), row(b"y", 64)],
                &mut quiet
            ),
            Ok(vec![row(b"y", 64).unwrap()])
        );
    }

    #[test]
    fn iterator_and_oversize_errors_discard_prefix_even_at_full_budget() {
        for (candidate, reason) in [
            (Err("read".into()), "read"),
            (row(b"b", 2_000_001), "kv larger than batch limit"),
        ] {
            let mut input = Some(vec![row(b"a", 2_000_000), candidate]);
            let result = send_pages(
                |_| input.take().unwrap(),
                |_| {},
                |_| panic!("partial frame"),
            );
            assert_eq!(result, Err(NodeError::EvmKvsWrite(reason.into())));
        }
    }

    #[test]
    fn send_failure_stops_before_another_scan_or_done() {
        let result = send_pages(
            |resume| {
                assert!(resume.is_none());
                [row(b"a", 33)]
            },
            |_| panic!(),
            |msg| {
                assert!(matches!(msg, EvmKvsMsg::Batch(_)));
                Err(NodeError::PeerTimeout)
            },
        );
        assert_eq!(result, Err(NodeError::PeerTimeout));
    }

    #[test]
    fn shared_registry_claim_released_after_snapshot_close() {
        use super::{ConnectionRegistry, EvmKvsSource, GossipPeerPolicy};
        use net_utils::gossip::{BroadcastGroup, TcpGreeting, TcpId};
        use std::{
            net::{Ipv4Addr, TcpListener, TcpStream},
            sync::Mutex,
            time::{Duration, Instant},
        };

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let mut stream = FramedTcpStream::new(accepted, 4_000_000, 4_000_000).unwrap();

        let registry = Mutex::new(ConnectionRegistry::for_gossip(true));
        registry
            .lock()
            .unwrap()
            .admit_connection(
                Ipv4Addr::LOCALHOST,
                true,
                true,
                Duration::ZERO,
                Instant::now(),
            )
            .unwrap();
        let mut gossip = GossipListener::WithSharedRegistry {
            connections: &registry,
            policy: GossipPeerPolicy::Any,
        };
        let session = GossipSession {
            request: TcpGreeting {
                send_abci: true,
                broadcast_group: BroadcastGroup::Default,
                id: TcpId::Live,
            },
            next: GossipNext::SendEvmKvs {
                source: EvmKvsSource {
                    directory: "unused".into(),
                    word: 0,
                },
                close_after: true,
            },
        };
        let finished = gossip
            .finish_gossip_snapshot(
                &mut stream,
                session,
                |_| {
                    Ok::<_, String>(|_: Option<&[u8]>| Vec::<Result<Row, String>>::new())
                },
                |_| {},
            )
            .unwrap();
        assert_eq!(finished.next, GossipNext::Close);
        assert!(registry.lock().unwrap().is_empty());
    }
}
