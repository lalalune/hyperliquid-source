//! `decode` against the twelve bounded decodes of #115 (0x26fe940, 0x26ff210, 0x26ff830, 0x2700010, 0x27005e0,
//! 0x58606f0, 0x5860830, 0x5860970, 0x5860a90, 0x5860bb0, 0x5860cd0 and 0x5860e10), run end to end.
//!
//! Rows come from research/work-items/RE-005-i3907-limited-decode-emulation/verify.py. A row fixes the state of tokio's
//! thread-local context, the result or error (or the panic) and the bytes that the target's encoder gives for the
//! value. Each context of the rows is built here with real runtimes and threads. The target keeps rows of a repeated
//! key in maps, where the last one wins; the crate's wire types keep them as sent, so `Show` applies that rule first.
//! Allocator calls and the raw context bytes are not compared.

use super::decode;
use crate::EvmKvsMsg;
use crate::gossip::TcpGreeting;
use bincode_fork::abci::AbciStreamGreeting;
use bincode_fork::block_rows::BlobRow;
use bincode_fork::de::{
    BlockHeaderWire, BlockParentWire, BlockWire, ClientWire, GossipResponse, GossipRpcRequest, QuorumWire, ReplayWire,
    TimeoutWire, decode_reply,
};
use bincode_fork::error::AllowedEnumVariants;
use bincode_fork::forward::{Body, ForwardFrame};
use bincode_fork::{Decode, DecodeError, DecoderImpl, Encode, Reader, encode_to_vec, standard};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{LazyLock, mpsc};
use tokio::runtime::{Builder, Handle, Runtime};

const ROWS: &str =
    include_str!("../../../../../research/work-items/RE-005-i3907-limited-decode-emulation/vectors.tsv");
const COUNTS: &str = "current noreturn=150, direct err=3049, direct ok=1001, entered err=3049, entered ok=1001, first err=50, \
first ok=100, gone noreturn=150, outside err=3049, outside ok=1001, worker err=50, worker ok=100";

#[derive(Clone)]
struct Row {
    case: String,
    what: String,
    input: Vec<u8>,
    limit: u64,
    want: [String; 3],
}

fn rows() -> Vec<Row> {
    let mut last = Vec::new();
    let mut lines = ROWS.lines();
    assert_eq!(lines.next().unwrap(), "case\tkind\tinput\tlimit\trefuse\tstatus\toutput\tcontext\tencoded\tcalls");
    lines
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 10, "{line}");
            let input = match (f[2], f[2].strip_prefix('^')) {
                ("-", _) => Vec::new(),
                (_, Some(n)) => last[..n.parse().unwrap()].to_vec(),
                (hex, None) => {
                    last = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
                    last.clone()
                }
            };
            Row {
                case: f[0].into(),
                what: f[1].into(),
                input,
                limit: if f[3] == "-" { u64::MAX } else { f[3].parse().unwrap() },
                want: [f[5].into(), f[6].into(), f[8].into()],
            }
        })
        .collect()
}

fn error(e: &DecodeError) -> String {
    match e {
        DecodeError::UnexpectedEnd { additional } => format!("UnexpectedEnd({additional})"),
        DecodeError::LimitExceeded => "LimitExceeded".into(),
        DecodeError::InvalidBytesLength => "InvalidBytesLength".into(),
        DecodeError::OtherString(text) => format!("OtherString({text})"),
        DecodeError::InvalidBooleanValue(found) => format!("InvalidBooleanValue({found})"),
        DecodeError::InvalidIntegerType { expected, found } => {
            format!("InvalidIntegerType({},{})", *expected as u8, *found as u8)
        }
        DecodeError::UnexpectedVariant { type_name, found, allowed: AllowedEnumVariants::Range { min, max } } => {
            format!("UnexpectedVariant({type_name},{found},{min}..{max})")
        }
        other => panic!("unexpected error {other:?}"),
    }
}

/// Keep the last row of each key, in key order.
fn last_wins<T, K: Ord>(rows: &mut Vec<T>, key: impl Fn(&T) -> K) {
    let kept: BTreeMap<K, T> = rows.drain(..).map(|row| (key(&row), row)).collect();
    rows.extend(kept.into_values());
}

fn quorum(q: &mut QuorumWire) {
    last_wins(&mut q.votes, |row| row.0);
}

fn timeout(t: &mut TimeoutWire) {
    last_wins(&mut t.votes, |row| row.0);
    quorum(&mut t.quorum);
}

fn header(h: &mut BlockHeaderWire) {
    match &mut h.parent {
        BlockParentWire::Quorum(q) => quorum(q),
        BlockParentWire::Timeout { certificate, extra } => {
            timeout(certificate);
            extra.iter_mut().for_each(quorum);
        }
    }
}

fn block(b: &mut BlockWire) {
    header(&mut b.header);
    if let Some(proof) = &mut b.commit_proof {
        header(&mut proof.header);
        quorum(&mut proof.quorum);
    }
}

/// A decoded value with the target's map contents.
trait Show: Decode + Encode {
    fn normalize(&mut self) {}
}

impl Show for TcpGreeting {}
impl Show for EvmKvsMsg {}
impl Show for GossipRpcRequest {}
impl Show for (u64, [u8; 32]) {}

impl Show for AbciStreamGreeting {
    fn normalize(&mut self) {
        if let Self::Kind0 { hash, .. } = self {
            hash.normalize_maps();
        }
    }
}

impl Show for GossipResponse {
    fn normalize(&mut self) {
        if let Self::ClientBlocks(Ok(rows)) = self {
            rows.iter_mut().for_each(|row: &mut ClientWire| block(&mut row.block));
        }
    }
}

impl Show for ReplayWire {
    fn normalize(&mut self) {
        if let Self::Block { block: b, .. } = self {
            block(b);
        }
    }
}

impl Show for ForwardFrame {
    fn normalize(&mut self) {
        match &mut self.body {
            Body::Timeout(t) => timeout(t),
            Body::Header(_, h) => header(h),
            Body::TimeoutVote(.., q) => quorum(q),
            Body::Status(_, status) => {
                let Some(snapshot) = &mut status.snapshot else { return };
                if let Some((weights, addresses)) = &mut snapshot.map_and_set {
                    last_wins(weights, |row| row.0);
                    last_wins(addresses, |key| *key);
                }
                snapshot.addresses.iter_mut().for_each(|keys| last_wins(keys, |key| *key));
                last_wins(&mut snapshot.values, |row| row.0);
            }
            Body::Opaque(_) | Body::Vote(..) | Body::Pair(..) => {}
        }
    }
}

/// The optional reply has a free decoding function.
struct Reply(Option<Vec<BlobRow>>);

impl Decode for Reply {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decode_reply(d).map(Self)
    }
}

impl Encode for Reply {
    fn encode<W: bincode_fork::Writer>(
        &self,
        e: &mut bincode_fork::EncoderImpl<W>,
    ) -> Result<(), bincode_fork::EncodeError> {
        self.0.encode(e)
    }
}

impl Show for Reply {
    fn normalize(&mut self) {
        self.0.iter_mut().flatten().for_each(|row| header(&mut row.header));
    }
}

fn one<D: Show>(row: &Row, blocking: bool) -> [String; 3] {
    match catch_unwind(AssertUnwindSafe(|| decode::<D>(&row.input, row.limit, blocking, ""))) {
        Ok(Ok(mut value)) => {
            value.normalize();
            let bytes = encode_to_vec(&value, standard()).unwrap();
            let text = if bytes == row.input { "=".into() } else { bytes.iter().map(|b| format!("{b:02x}")).collect() };
            ["ok".into(), "value".into(), text]
        }
        Ok(Err(e)) => ["err".into(), error(&e), "-".into()],
        Err(panic) => ["noreturn".into(), panic_text(&*panic), "-".into()],
    }
}

fn panic_text(panic: &(dyn std::any::Any + Send)) -> String {
    panic.downcast_ref::<String>().cloned().or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string())).unwrap()
}

fn run(row: &Row) -> [String; 3] {
    let mut part = row.what.split(':');
    let (name, _, context) = (part.next().unwrap(), part.next().unwrap(), part.next().unwrap());
    let blocking = context != "direct";
    match name {
        "greeting" => one::<TcpGreeting>(row, blocking),
        "abci" | "abci2" => one::<AbciStreamGreeting>(row, blocking),
        "response" | "response2" => one::<GossipResponse>(row, blocking),
        "page" | "page2" => one::<EvmKvsMsg>(row, blocking),
        "message" => one::<ForwardFrame>(row, blocking),
        "request" => one::<GossipRpcRequest>(row, blocking),
        "stream" => one::<ReplayWire>(row, blocking),
        "reply" => one::<Reply>(row, blocking),
        "keyed" => one::<(u64, [u8; 32])>(row, blocking),
        other => panic!("unknown decoder {other}"),
    }
}

thread_local! {
    static LATE: Late = const { Late(Cell::new(None)) };
}

/// Runs a row while the thread ends, after tokio's own thread local is gone.
struct Late(Cell<Option<(Row, mpsc::Sender<[String; 3]>)>>);

impl Drop for Late {
    fn drop(&mut self) {
        let (row, out) = self.0.take().unwrap();
        out.send(run(&row)).unwrap();
    }
}

fn all(rows: Vec<Row>, each: impl Fn(&Row) -> [String; 3]) -> Vec<(Row, [String; 3])> {
    rows.into_iter().map(|row| (each(&row), row)).map(|(got, row)| (row, got)).collect()
}

#[test]
fn bounded_decodes_match_node115_in_every_tokio_context() {
    let mut groups = BTreeMap::<String, Vec<Row>>::new();
    let mut counts = BTreeMap::<String, usize>::new();
    for row in rows() {
        let context = row.what.rsplit(':').next().unwrap().to_string();
        if row.want[0] == "noreturn" && !matches!(&*context, "current" | "gone") {
            continue; // a refused allocation does not return
        }
        *counts.entry(format!("{context} {}", row.want[0])).or_default() += 1;
        groups.entry(context).or_default().push(row);
    }
    let multi = Builder::new_multi_thread().worker_threads(2).build().unwrap();
    let mut results = Vec::new();
    for (context, rows) in groups {
        results.extend(match &*context {
            "direct" => all(rows, run),
            // This thread has used the context before, and no runtime is entered now.
            "outside" => {
                multi.block_on(async {});
                all(rows, run)
            }
            "first" => all(rows, |row| std::thread::scope(|s| s.spawn(|| run(row)).join().unwrap())),
            "entered" => multi.block_on(async { all(rows, run) }),
            "worker" => multi.block_on(multi.spawn(async { all(rows, run) })).unwrap(),
            "current" => Builder::new_current_thread().build().unwrap().block_on(async { all(rows, run) }),
            "gone" => all(rows, |row| {
                let (send, receive) = mpsc::channel();
                let row = row.clone();
                std::thread::spawn(move || {
                    LATE.with(|late| late.0.set(Some((row, send)))); // registered first, dropped last
                    let _ = Handle::try_current();
                });
                receive.recv().unwrap()
            }),
            other => panic!("unknown context {other}"),
        });
    }
    let different: Vec<String> = results
        .iter()
        .filter(|(row, got)| {
            if row.want[0] == "noreturn" {
                got[0] != "noreturn" || !row.want[1].contains(got[1].as_str()) && !row.want[1].starts_with("access_error")
            } else {
                *got != row.want
            }
        })
        .map(|(row, got)| format!("case {} {}: {got:?} != {:?}", row.case, row.what, row.want).chars().take(600).collect())
        .collect();
    assert!(different.is_empty(), "{} rows differ, first: {:#?}", different.len(), &different[..different.len().min(8)]);
    let counts: Vec<String> = counts.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(", "), COUNTS);
}

/// Whether this thread may block on a runtime, seen while a value is decoded.
struct MayBlock(bool);

impl Decode for MayBlock {
    fn decode<R: Reader>(_: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(Self(may_block()))
    }
}

fn may_block() -> bool {
    static OTHER: LazyLock<Runtime> = LazyLock::new(|| Builder::new_current_thread().build().unwrap());
    catch_unwind(AssertUnwindSafe(|| OTHER.block_on(async {}))).is_ok()
}

/// The `context` column: with a runtime entered, the third number is 1 before the decoder, 2 (not entered) while it runs
/// and 1 again after it.
#[test]
fn the_runtime_entry_is_put_aside_only_while_decoding() {
    let look = |blocking| (may_block(), decode::<MayBlock>(&[], 0, blocking, "").unwrap().0, may_block());
    assert_eq!(look(false), (true, true, true));
    assert_eq!(look(true), (true, true, true));
    let multi = Builder::new_multi_thread().worker_threads(2).build().unwrap();
    multi.block_on(async {
        assert_eq!(look(false), (false, false, false));
        assert_eq!(look(true), (false, true, false));
    });
    multi.block_on(multi.spawn(async move { assert_eq!(look(true), (false, true, false)) })).unwrap();
}
