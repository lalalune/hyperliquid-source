//! RE-012 #3911: compare `ask_peer` with the 20 Ready outputs that the #115
//! validator RPC exchange 0x59f73d0 produced under tools/x86_115.py.
//!
//! Vectors: research/work-items/RE-012-i3911-rpc-exchange-outcomes/vectors.tsv,
//! derived from artifacts/node/115/hl-node (SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//! The request's own result is taken from the client replay of the same
//! case (RE-012-i3911-client-read-replay/vectors.tsv). The three conversion
//! cases reuse its `ok` row. A client error whose #115 Display was not run
//! has the outcome harness's placeholder text `<client error kind/detail>`.
//! The unknown-validator text is the one the outcome replay shows, built
//! here from the validator placeholder. The scripted conversion returns
//! N elements; this test keeps each element's trailing 32 bytes `(i+1)`.
use super::*;
use std::{
    collections::HashMap,
    future::pending,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::time::{Instant, sleep};

const OUTCOMES: &str = "../../research/work-items/RE-012-i3911-rpc-exchange-outcomes/vectors.tsv";
const CLIENT: &str = "../../research/work-items/RE-012-i3911-client-read-replay/vectors.tsv";
const VALIDATOR: &str = "H160(2222222222222222222222222222222222222207)";

type Item = [u8; 32];

fn rows(path: &str) -> (Vec<String>, Vec<Vec<String>>) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path);
    let text = std::fs::read_to_string(path).expect("vectors");
    let mut lines = text
        .lines()
        .map(|line| line.split('\t').map(str::to_owned).collect());
    (lines.next().unwrap(), lines.collect())
}

fn unhex(hex: &str) -> String {
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    String::from_utf8(bytes).unwrap()
}

fn paused(future: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(future);
}

/// The request's outcome, from the client replay's `result_hex`.
enum Scripted {
    Decoded,
    Failed(String),
    Pending,
}

fn scripted(case: &str, result: &str) -> Scripted {
    let fields: Vec<&str> = result.split('\x1f').collect();
    match fields[0] {
        "ok" => Scripted::Decoded,
        "err" if fields[1] == "message" => Scripted::Failed(fields[2].into()),
        "err" => Scripted::Failed(format!("<client error {}>", fields[1..].join("/"))),
        "exchange_err" if case == "unknown_validator" => {
            Scripted::Failed(format!("BUG: unknown validator: {VALIDATOR}"))
        }
        "exchange_deadline" => Scripted::Pending,
        other => panic!("{case}: {other}"),
    }
}

fn tag(reply: &PeerReply<Item>) -> &'static str {
    match reply {
        PeerReply::Response(_) => "0x2e",
        PeerReply::Unconverted => "0x14",
        PeerReply::Undecoded => "0x11",
        PeerReply::Error(_) => "0x13",
    }
}

/// (record, record_word, record_flag, last_hash) as the vectors spell them.
fn project(record: PeerRecord<'_, Item>) -> [String; 4] {
    match record {
        PeerRecord::TimedOut => ["Peer timed out", "-", "-", "-"].map(String::from),
        PeerRecord::Response { len, last } => [
            "Peer response".into(),
            format!("{len:#x}"),
            u8::from(last.is_some()).to_string(),
            last.map_or("-".into(), |item| {
                item.iter().map(|b| format!("{b:02x}")).collect()
            }),
        ],
        PeerRecord::Other(_) => {
            ["Peer response", "&result (rsp+0x1658)", "2", "-"].map(String::from)
        }
    }
}

struct Dropped(Arc<AtomicBool>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn ask_peer_matches_the_115_exchange_outcomes() {
    let (header, outcomes) = rows(OUTCOMES);
    assert_eq!(
        header.join("\t"),
        "case\tconvert\tpolls\ttag\ttext_hex\tvec_len\trecord\trecord_word\trecord_flag\tlast_hash\tlock_during\tlock_after\texchange_drop_tag"
    );
    let (client_header, client_rows) = rows(CLIENT);
    assert_eq!(client_header[4], "result_hex");
    let client: HashMap<String, String> = client_rows
        .into_iter()
        .map(|row| (row[0].clone(), unhex(&row[4])))
        .collect();
    let mut tags = vec![];
    for row in &outcomes {
        let case = row[0].as_str();
        let base = match case {
            "ok_converted_empty" | "ok_converted_none" | "ok_decoded_none" => "ok",
            other => other,
        };
        let request = scripted(case, &client[base]);
        let timed_out = matches!(request, Scripted::Pending);
        let converted: Option<Vec<Item>> = match row[1].as_str() {
            "none" => None,
            n => Some((1..=n.parse::<u8>().unwrap()).map(|i| [i; 32]).collect()),
        };
        paused(async move {
            let node = Mutex::new(vec![]);
            let dropped = Arc::new(AtomicBool::new(false));
            let guard = Dropped(dropped.clone());
            let decoded = case != "ok_decoded_none";
            let start = Instant::now();
            let reply = ask_peer(
                async move {
                    let _guard = guard;
                    match request {
                        Scripted::Decoded => Ok(decoded.then_some(())),
                        Scripted::Failed(text) => Err(anyhow::Error::msg(text)),
                        Scripted::Pending => pending().await,
                    }
                },
                |()| converted,
                &node,
                |records: &mut Vec<[String; 4]>, record| {
                    // lock_during = 1; the timed future is already gone.
                    assert!(node.is_locked(), "{case}");
                    assert!(dropped.load(Ordering::SeqCst), "{case}");
                    records.push(project(record));
                },
            )
            .await;
            // lock_after = 0
            assert!(!node.is_locked(), "{case}");
            assert_eq!(row[10..12], ["1", "0"], "{case}");
            let elapsed = start.elapsed();
            let deadline = Duration::from_secs(3);
            assert_eq!(
                elapsed,
                if timed_out { deadline } else { Duration::ZERO },
                "{case}"
            );
            assert_eq!(
                row[12],
                if timed_out { "0x2f" } else { row[3].as_str() },
                "{case}"
            );
            assert_eq!(tag(&reply), row[3], "{case}");
            match &reply {
                PeerReply::Error(text) => assert_eq!(*text, unhex(&row[4]), "{case}"),
                _ => assert_eq!(row[4], "", "{case}"),
            }
            match &reply {
                PeerReply::Response(items) => assert_eq!(items.len().to_string(), row[5], "{case}"),
                _ => assert_eq!(row[5], "-", "{case}"),
            }
            let records: Vec<Vec<String>> = node.into_inner().into_iter().map(Vec::from).collect();
            assert_eq!(records, [row[6..10].to_vec()], "{case}");
        });
        tags.push(row[3].clone());
    }
    assert_eq!(outcomes.len(), 20);
    for (tag, count) in [("0x2e", 6), ("0x13", 12), ("0x14", 1), ("0x11", 1)] {
        assert_eq!(tags.iter().filter(|t| *t == tag).count(), count, "{tag}");
    }
}

#[test]
fn ask_peer_deadline_is_three_seconds_and_spans_the_whole_request() {
    paused(async {
        let node = Mutex::new(0);
        let count = |records: &mut i32, record: PeerRecord<'_, Item>| {
            assert_eq!(record, PeerRecord::TimedOut);
            *records += 1;
        };
        // Two stages that each fit, but not together.
        let start = Instant::now();
        let reply = ask_peer(
            async {
                sleep(Duration::from_millis(2_000)).await;
                sleep(Duration::from_millis(1_001)).await;
                Ok(Some(()))
            },
            |()| -> Option<Vec<Item>> { panic!("converted after the deadline") },
            &node,
            count,
        )
        .await;
        assert_eq!(start.elapsed(), Duration::from_secs(3));
        assert_eq!(
            reply,
            PeerReply::Error("lu::timeout ask_peer: deadline has elapsed".into())
        );
        assert_eq!(*node.lock(), 1);

        let start = Instant::now();
        let reply = ask_peer(
            async {
                sleep(Duration::from_millis(2_999)).await;
                Err(anyhow::anyhow!("late"))
            },
            |()| -> Option<Vec<Item>> { unreachable!() },
            &node,
            |records: &mut i32, record| {
                assert!(matches!(record, PeerRecord::Other(PeerReply::Error(_))));
                *records += 10;
            },
        )
        .await;
        assert_eq!(start.elapsed(), Duration::from_millis(2_999));
        assert_eq!(reply, PeerReply::Error("RPC request error: late".into()));
        assert_eq!(*node.lock(), 11);
    });
}

#[test]
fn ask_peer_error_text_is_the_top_level_message_only() {
    // anyhow Display without the alternate flag, as at 0x59f8806.
    paused(async {
        let node = Mutex::new(());
        let reply = ask_peer(
            async { Err::<Option<()>, _>(anyhow::anyhow!("inner").context("outer")) },
            |()| -> Option<Vec<Item>> { unreachable!() },
            &node,
            |_, _| {},
        )
        .await;
        assert_eq!(reply, PeerReply::Error("RPC request error: outer".into()));
    });
}
