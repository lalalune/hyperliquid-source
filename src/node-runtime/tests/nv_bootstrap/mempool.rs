use super::*;
use node_runtime::{
    SharedStreamMsg,
    gossip_rpc::wire::ReplayPayload,
    peer_sync::{MempoolLog, MempoolTx, NvDisconnect, NvForwardIo},
};
use node115_nested_certificate_decision::{keccak::keccak256, recover::Secp256k1};
use std::{
    cell::Cell,
    fs,
    future::ready,
    path::PathBuf,
    pin::pin,
    task::{Context as Cx, Poll, Waker},
};

const INPUT: &str =
    include_str!("../../../../research/work-items/RE-012-node115-gossip-nv-mempool/decisions.tsv");

fn bytes(s: &str) -> Vec<u8> {
    if s == "-" {
        return vec![];
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Home(PathBuf);
impl Drop for Home {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Curve<'a> {
    row: &'a [&'a str],
    called: Cell<bool>,
}

impl Secp256k1 for Curve<'_> {
    fn recover(&self, r: &[u8; 32], s: &[u8; 32], id: u8, digest: &[u8; 32]) -> Option<[u8; 64]> {
        assert!(!self.called.replace(true));
        assert_eq!(hex(digest), self.row[5]);
        let data = bytes(self.row[0]);
        let sig = &data[data.len() - 65..];
        assert_eq!(r, &sig[..32]);
        assert_eq!(s, &sig[32..64]);
        assert_eq!(id, 0);
        (self.row[2] == "0").then_some([9; 64])
    }
}

struct Writer {
    rows: Vec<Vec<&'static str>>,
    next: usize,
    writing: bool,
    log: MempoolLog,
    now: NaiveDateTime,
}

impl NvStreamIo for Writer {
    fn now(&mut self) -> NaiveDateTime {
        self.now
    }
    fn closed(&mut self) -> bool {
        unreachable!()
    }
    fn override_fraction(&mut self) -> Option<f64> {
        unreachable!()
    }
    fn warn(&mut self, _: ExecutionWait) {
        unreachable!()
    }
    fn wait(&mut self, _: Duration) {
        unreachable!()
    }
    fn send(&mut self, _: Client) -> bool {
        unreachable!()
    }
}

impl NvForwardIo<u8> for Writer {
    fn lagged(&mut self, _: Ipv4Addr, _: u64) {
        unreachable!()
    }
    fn record_tx(&mut self, tx: MempoolTx<'_>) {
        assert!(!self.writing);
        self.writing = true;
        let row = &self.rows[self.next];
        if row[1] == "0" {
            assert_eq!(row[4], "-");
            return;
        }
        let curve = Curve {
            row,
            called: Cell::new(false),
        };
        let mut actions = vec![];
        let mut clock = false;
        self.log.record(
            tx,
            &curve,
            |kind, data| {
                assert!(curve.called.get());
                let raw: String = data.iter().map(|b| format!("{b:02x}")).collect();
                actions.push(format!("{kind}:{raw}"));
                (data == b"valid").then(|| ["msg", "one", "two"][kind as usize])
            },
            || {
                clock = true;
                self.now
            },
        );
        assert_eq!(curve.called.get(), row[5] != "-", "case {}", self.next);
        assert_eq!(clock, row[4] == "418", "case {}", self.next);
        assert_eq!(
            actions.join(","),
            row[6].trim_matches('-'),
            "case {}",
            self.next
        );
    }
    fn send_tx(&mut self, tx: SharedStreamMsg) -> bool {
        assert!(self.writing);
        self.writing = false;
        let row = &self.rows[self.next];
        assert_eq!(tx.as_bytes(), bytes(row[0]));
        let published = row[3] == "0";
        assert_eq!(
            format!("{}:{}", hex(&keccak256(tx.as_bytes())), u8::from(published)),
            row[9]
        );
        self.next += 1;
        published
    }
    fn disconnected(&mut self, _: Ipv4Addr, error: Option<&NvStreamError<u8>>) {
        assert!(error.is_none());
        assert_eq!(self.next, self.rows.len());
    }
}

fn drive(io: &mut Writer) {
    let mut stream = NvStream::new(41);
    let (sender, receiver) = stream.start_channel([3, 11]);
    for row in &io.rows {
        sender.send(ReplayPayload::Tx(bytes(row[0]))).unwrap();
    }
    drop(sender);
    let execution = execution([2; 20]);
    let n = io.rows.len();
    let mut cx = Cx::from_waker(Waker::noop());
    let mut task = pin!(receiver.forward(
        Ipv4Addr::LOCALHOST,
        &execution,
        io,
        async |_, _, _, _| unreachable!(),
        |_, _, _| unreachable!(),
        |delay| {
            assert_eq!(delay, Duration::from_millis(100));
            ready(())
        },
    ));
    for _ in 0..n {
        assert!(task.as_mut().poll(&mut cx).is_pending());
    }
    assert!(matches!(
        task.as_mut().poll(&mut cx),
        Poll::Ready(Ok(NvDisconnect::Reconnect))
    ));
}

#[test]
fn log_valid_bundles_and_forward_every_original_transaction() {
    let home = std::env::temp_dir().join(format!("nv-mempool-{}", std::process::id()));
    fs::create_dir(&home).unwrap();
    let home = Home(home);
    let epoch = "1970-01-01T00:00:00".parse().unwrap();
    let mut io = Writer {
        rows: INPUT
            .lines()
            .skip(1)
            .map(|line| line.split('\t').collect())
            .collect(),
        next: 0,
        writing: false,
        log: MempoolLog::open(home.0.to_str().unwrap(), || epoch, || 3),
        now: epoch,
    };
    assert_eq!(io.rows.len(), 359);
    let expected: Vec<u8> = io.rows.iter().flat_map(|r| bytes(r[7])).collect();
    assert_eq!(expected.iter().filter(|b| **b == b'\n').count(), 140);
    drive(&mut io);
    // Reuse the worker's writer on reconnect. Two identical transactions
    // in the same hour still produce two lines, including after sink closure.
    let example = io
        .rows
        .iter()
        .find(|r| r[7] != "-" && r[3] == "1")
        .unwrap()
        .clone();
    let line = String::from_utf8(bytes(example[7])).unwrap();
    io.rows = vec![example; 2];
    io.next = 0;
    io.now = "1970-01-01T01:00:00.123456".parse().unwrap();
    drive(&mut io);
    drop(io);
    let dir = home.0.join("data/mempool_txs/hourly/19700101");
    let actual = fs::read(dir.join("0")).unwrap();
    for (i, (a, b)) in actual
        .split(|b| *b == b'\n')
        .zip(expected.split(|b| *b == b'\n'))
        .enumerate()
    {
        assert_eq!(
            std::str::from_utf8(a).unwrap(),
            std::str::from_utf8(b).unwrap(),
            "line {i}"
        );
    }
    assert_eq!(actual.len(), expected.len());
    assert_eq!(
        fs::read_to_string(dir.join("1")).unwrap(),
        line.replace("T00:00:00", "T01:00:00.123456").repeat(2)
    );
}
