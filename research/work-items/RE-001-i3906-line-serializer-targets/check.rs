//! Independent reference writers and synthetic data for the #115 compact line paths.
use base::records::Liner;
use chrono::NaiveDateTime;
use handoff::ReferenceRow;
use node::diag::*;
use replica_reference::{
    entry::{write_entry, write_quoted_text, ActionResult, Entry},
    record::{self, write_record, Header, Record},
    Response as RefResponse,
};
use serde::Serialize;
use std::{
    fs,
    io::{self, Write},
    mem::{offset_of, size_of},
    sync::Arc,
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn opaque(_: *const u8) {
    panic!("unexpected sampling path")
}

type Archive = Replica<String, Outcome>;
const DATE: &str = "2024-02-29T07:08:09.010203";
const ERROR: &str = "test\tλ\"\\\0\n";
fn now() -> NaiveDateTime {
    DATE.parse().unwrap()
}
fn word(i: usize) -> [u8; 32] {
    std::array::from_fn(|n| (i + 13 * n) as u8)
}
fn hex(v: &[u8]) -> String {
    let mut out = String::from("0x");
    for b in v {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn offsets() {
    retain();
    assert_eq!(size_of::<OrderStatus>(), 48);
    assert_eq!(size_of::<CancelStatus>(), 24);
    assert_eq!(
        (
            size_of::<Quorum>(),
            offset_of!(Quorum, d),
            offset_of!(Quorum, height)
        ),
        (40, 0, 32)
    );
    assert_eq!(size_of::<Block<String>>(), 88);
    assert_eq!(
        [
            offset_of!(Block<String>, signed_action_bundles),
            offset_of!(Block<String>, round),
            offset_of!(Block<String>, parent_round),
            offset_of!(Block<String>, hardfork),
            offset_of!(Block<String>, time),
            offset_of!(Block<String>, proposer)
        ],
        [0, 24, 32, 40, 56, 68]
    );
    assert_eq!(
        (
            size_of::<Archive>(),
            offset_of!(Archive, resps),
            offset_of!(Archive, height)
        ),
        (136, 88, 128)
    );
    assert_eq!(
        (
            size_of::<Responses<Outcome>>(),
            offset_of!(Responses<Outcome>, 1)
        ),
        (56, 32)
    );
    assert_eq!(
        (
            size_of::<Outcome>(),
            offset_of!(Outcome, user),
            offset_of!(Outcome, res)
        ),
        (64, 40, 0)
    );
    assert_eq!(size_of::<Option<Response<Outcome>>>(), 40);
    assert_eq!(size_of::<Bundle<String>>(), 40);
    assert_eq!(
        (offset_of!(Bundle<String>, 0), offset_of!(Bundle<String>, 1)),
        (0, 32)
    );
    assert_eq!(
        (
            offset_of!(Signed<String>, broadcaster_nonce),
            offset_of!(Signed<String>, broadcaster)
        ),
        (24, 32)
    );
}

fn outcomes() -> Vec<(Outcome, Vec<u8>)> {
    use FActionSuccess as S;
    use FSignedActionResult as F;
    let bytes = [0xa1; 20];
    let mut result = Vec::new();
    let mut add = |item, reference| {
        let mut out = Vec::new();
        write_entry(
            &mut out,
            &Entry {
                user: Some(bytes),
                result: reference,
            },
        )
        .unwrap();
        result.push((
            Outcome {
                user: Some(Address(bytes)),
                res: item,
            },
            out,
        ));
    };
    add(F::Err(ErrorText(ERROR.into())), ActionResult::Error(ERROR));
    add(F::Ok(S::Default), ActionResult::Default);
    add(
        F::Ok(S::CreateVault(VaultAddress(Address(bytes)))),
        ActionResult::CreateVault(bytes),
    );
    add(
        F::Ok(S::CreateSubAccount(Address(bytes))),
        ActionResult::CreateSubAccount(bytes),
    );
    add(F::Ok(S::Token(TokenIndex(Word(0)))), ActionResult::Token(0));
    add(F::Ok(S::Spot(Word(u64::MAX))), ActionResult::Spot(u64::MAX));
    for v in [false, true] {
        add(
            F::Ok(S::ValidatorVote(v.into())),
            ActionResult::ValidatorVote(v),
        );
    }
    let mut literal = |value, tag: &str, data: &str| {
        let expected = format!(
            r#"{{"user":null,"res":{{"status":"ok","response":{{"type":"{tag}","data":{data}}}}}}}"#
        );
        result.push((
            Outcome {
                user: None,
                res: F::Ok(value),
            },
            expected.into_bytes(),
        ));
    };
    literal(
        S::Order(OrderReply {
            statuses: Collection(vec![
                OrderStatus::WaitingForFill,
                OrderStatus::WaitingForTrigger,
                OrderStatus::Resting {
                    oid: Height(7),
                    cloid: None,
                },
                OrderStatus::Filled {
                    total: Amount(0.5),
                    price: Amount(11.25),
                    oid: Height(8),
                    cloid: None,
                },
                OrderStatus::Error("declined".into()),
            ]),
        }),
        "order",
        r#"{"statuses":["waitingForFill","waitingForTrigger",{"resting":{"oid":7}},{"filled":{"totalSz":"0.5","avgPx":"11.25","oid":8}},{"error":"declined"}]}"#,
    );
    literal(
        S::Cancel(CancelReply {
            statuses: Collection(vec![
                CancelStatus::Success,
                CancelStatus::Error("cancel".into()),
            ]),
        }),
        "cancel",
        r#"{"statuses":["success",{"error":"cancel"}]}"#,
    );
    literal(
        S::Liquidation(Collection(vec![0, 9, u64::MAX])),
        "liquidation",
        "[0,9,18446744073709551615]",
    );
    literal(
        S::TwapOrder(TwapOrderReply {
            status: Twap::Running { id: Height(31) },
        }),
        "twapOrder",
        r#"{"status":{"running":{"twapId":31}}}"#,
    );
    literal(
        S::TwapOrder(TwapOrderReply {
            status: Twap::Error("interrupted".into()),
        }),
        "twapOrder",
        r#"{"status":{"error":"interrupted"}}"#,
    );
    literal(
        S::TwapCancel(TwapCancelReply {
            status: CancelStatus::Success,
        }),
        "twapCancel",
        r#"{"status":"success"}"#,
    );
    literal(
        S::TrailingStop(TrailingStopReply { oid: Height(9) }),
        "trailingStop",
        r#"{"oid":9}"#,
    );
    literal(
        S::GovernanceProposal(Digest(word(3))),
        "governanceProposal",
        &format!("\"{}\"", hex(&word(3))),
    );
    literal(
        S::SetGlobal(Collection(vec!["lower".into(), "upper".into()])),
        "setGlobal",
        r#"["lower","upper"]"#,
    );
    literal(
        S::Delayed(DelayedReply {
            delayed_until: Height(88),
            id: DelayId {
                height: Height(44),
                tx_index: Height(9),
            },
        }),
        "delayed",
        r#"{"delayedUntil":88,"id":{"height":44,"tx_index":9}}"#,
    );
    result
}

#[test]
fn all_result_variants() {
    let list = outcomes();
    assert_eq!(list.len(), 18);
    for (v, want) in list {
        assert_eq!(serde_json::to_vec(&v).unwrap(), want);
    }
}

struct Limited(Vec<u8>, usize);
impl Write for Limited {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.1.min(b.len()).min(7);
        if !b.is_empty() && n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.0.extend_from_slice(&b[..n]);
        self.1 -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn prefixes<T: Serialize>(v: &T, line: &[u8]) -> usize {
    let body = line.strip_suffix(b"\n").unwrap();
    assert_eq!(serde_json::to_vec(v).unwrap(), body);
    for k in 0..=body.len() {
        let mut out = Limited(buffer(k), k);
        let status = serde_json::to_writer(&mut out, v);
        if k == body.len() {
            status.unwrap();
        } else {
            assert!(status.unwrap_err().is_io());
        }
        assert_eq!(out.0, &body[..k]);
    }
    line.len()
}

#[test]
fn quorum_lines() {
    let mut sink = Liner::new("heights.jsonl".into());
    let mut expected = Vec::new();
    let mut cuts = 0;
    for (idx, h) in (0..256u64)
        .chain([
            9,
            10,
            99,
            100,
            9999,
            10000,
            u32::MAX as u64,
            1 << 32,
            1 << 63,
            u64::MAX,
        ])
        .enumerate()
    {
        let d = match idx {
            0 => [0; 32],
            1 => [0xff; 32],
            _ => word(idx),
        };
        let mut row = ReferenceRow {
            height: h,
            digest: d,
            members: Default::default(),
        };
        let value = Quorum {
            d: Digest(d),
            height: Height(h),
        };
        let line = quorum_reference::quorum_log_line(&row);
        row.members.insert([9; 20]);
        assert_eq!(line, quorum_reference::quorum_log_line(&row));
        if idx < 3 || idx >= 256 {
            cuts += prefixes(&value, line.as_bytes());
        }
        quorum(&mut sink, &now(), &value);
        expected.extend_from_slice(line.as_bytes());
    }
    drop(sink);
    let result = fs::read("heights.jsonl").unwrap();
    assert_eq!(result, expected);
    assert_eq!(result.iter().filter(|&&b| b == 10).count(), 266);
    println!("quorum rows 266 bytes {} limits {cuts}", result.len());
}

fn fixture(count: usize, flavor: usize) -> (Archive, Vec<u8>) {
    let address = [0x37; 20];
    let mut payload = Vec::new();
    let mut observed = Vec::new();
    for i in 0..count {
        let actions: Vec<String> = match i % 3 {
            0 => vec![],
            1 => vec![ERROR.into()],
            _ => vec!["text".into(), "text".into()],
        };
        let model = Signed {
            signed_actions: actions.clone(),
            broadcaster_nonce: Word(i as u64),
            broadcaster: Address(address),
        };
        payload.push((Digest(word(i)), Shared(Arc::new(model))));
        observed.push(record::Bundle {
            reference: word(i),
            signed_actions: actions,
            broadcaster: address,
            broadcaster_nonce: i as u64,
        });
    }
    let mut full = Vec::new();
    let mut tuples = Vec::new();
    for n in 0..flavor.saturating_sub(1) {
        let (rows, oracle): (Vec<_>, Vec<_>) =
            outcomes().into_iter().take([0, 1, 18][n % 3]).unzip();
        full.push(Responses(Digest(word(123 - n)), rows));
        tuples.push((word(123 - n), oracle));
    }
    let code = [0xab; 32];
    let h = u64::MAX - count as u64;
    let mut line = Vec::new();
    let descriptor = Record {
        header: Header {
            time: DATE,
            round: 200,
            parent_round: 199,
            hardfork_version: 8,
            hardfork_round: 101,
            proposer: address,
        },
        bundles: &observed,
        responses: match flavor {
            0 => RefResponse::Null,
            1 => RefResponse::Hash(&code),
            _ => RefResponse::Full(&tuples),
        },
        height: h,
    };
    write_record(
        &mut line,
        descriptor,
        |out, item| write_quoted_text(out, item),
        |out, bytes| out.write_all(bytes),
    )
    .unwrap();
    let result = Replica {
        abci_block: Block {
            signed_action_bundles: Bundles(payload),
            round: Word(200),
            parent_round: Word(199),
            hardfork: Hardfork {
                version: Height(8),
                round: Word(101),
            },
            time: Time(now()),
            proposer: Address(address),
        },
        resps: match flavor {
            0 => None,
            1 => Some(Response::Hash(Digest(code))),
            _ => Some(Response::Full(full)),
        },
        height: Height(h),
    };
    (result, line)
}
#[test]
fn replica_lines() {
    let mut sink = Liner::new("replica.jsonl".into());
    let mut expected = Vec::new();
    let mut cuts = 0;
    let mut count = 0;
    for n in [0, 1, 2, 3, 11, 12, 127, 128, 129, 257] {
        for mode in [0, 1, 2, 3, 4, 7] {
            let (data, line) = fixture(n, mode);
            if (n == 0 && mode < 3) || (n == 2 && mode == 4) {
                cuts += prefixes(&data, &line);
            }
            if mode == 0 {
                assert!(line.windows(12).any(|p| p == b"\"resps\":null"));
            }
            replica(&mut sink, &now(), &data);
            expected.extend_from_slice(&line);
            count += 1;
        }
    }
    drop(sink);
    let result = fs::read("replica.jsonl").unwrap();
    assert_eq!(result.len(), expected.len());
    assert_eq!(result.iter().zip(&expected).position(|(x, y)| x != y), None);
    assert_eq!(result.iter().filter(|&&b| b == 10).count(), count);
    println!("replica rows {count} bytes {} limits {cuts}", result.len());
}
#[test]
fn optional_identifiers_and_amounts() {
    let item = OrderStatus::Filled {
        total: Amount(-0.0),
        price: Amount(1.25),
        oid: Height(u64::MAX),
        cloid: Some(Client([0xaf; 16])),
    };
    let want = format!(
        r#"{{"filled":{{"totalSz":"0.0","avgPx":"1.25","oid":18446744073709551615,"cloid":"{}"}}}}"#,
        hex(&[0xaf; 16])
    );
    assert_eq!(serde_json::to_string(&item).unwrap(), want);
    let item = OrderStatus::Resting {
        oid: Height(0),
        cloid: Some(Client([0; 16])),
    };
    let want = format!(r#"{{"resting":{{"oid":0,"cloid":"{}"}}}}"#, hex(&[0; 16]));
    assert_eq!(serde_json::to_string(&item).unwrap(), want);
}
