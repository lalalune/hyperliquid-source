//! Four sized encoders of #115 against Rust: 0x5823750 (forward frame), 0x58230c0 (twelve-way envelope),
//! 0x5822f70 (gossip response) and 0x5822c50 (block with an optional commit proof).
//!
//! Rows come from research/work-items/RE-005-i3907-envelope-emulation/verify.py, which lays out native values and
//! interprets the target's size pass, allocation and write pass. A value is written as numbers in decimal, bytes in
//! hex, "." for no bytes, and a count before each list.

use bincode_fork::block_rows::AttachmentRow;
use bincode_fork::de::{
    BlockHeaderWire, BlockParentWire, BlockSignature, BlockWire, ClientBlocksErrorWire, ClientWire, CommitProofWire,
    GossipResponse, GossipStatusWire, QuorumWire, TimeoutWire,
};
use bincode_fork::forward::{Body, Envelope12, ForwardFrame, SnapshotWire, StatusWire};
use bincode_fork::peers::{Peer, PeerSet};
use bincode_fork::state_record::{DatedRow, GroupRow, PresentPayload, RecordTail, SetRow, StateRecord};
use bincode_fork::{Encode, EncodeError, EncoderImpl, SizeWriter, encode_size, encode_to_vec, standard};
use node115_attachment_reader::Attachment;
use std::str::{FromStr, SplitWhitespace};

macro_rules! table {
    ($name:literal) => {
        include_str!(concat!("../../../research/work-items/RE-005-i3907-envelope-emulation/", $name)).lines().skip(1)
    };
}

struct Tokens<'a>(SplitWhitespace<'a>);

impl Tokens<'_> {
    fn n<T: FromStr>(&mut self) -> T {
        let t = self.0.next().unwrap();
        t.parse().unwrap_or_else(|_| panic!("number {t}"))
    }

    fn bytes(&mut self) -> Vec<u8> {
        match self.0.next().unwrap() {
            "." => Vec::new(),
            t => (0..t.len()).step_by(2).map(|i| u8::from_str_radix(&t[i..i + 2], 16).unwrap()).collect(),
        }
    }

    fn fixed<const N: usize>(&mut self) -> [u8; N] {
        self.bytes().try_into().unwrap()
    }

    fn words<const N: usize>(&mut self) -> [u64; N] {
        std::array::from_fn(|_| self.n())
    }

    fn list<T>(&mut self, row: impl Fn(&mut Self) -> T) -> Vec<T> {
        (0..self.n()).map(|_| row(self)).collect()
    }

    fn some<T>(&mut self, value: impl Fn(&mut Self) -> T) -> Option<T> {
        (self.n::<u8>() == 1).then(|| value(self))
    }

    fn keys(&mut self) -> Vec<[u8; 20]> {
        self.list(|t| t.fixed())
    }

    fn pairs(&mut self) -> Vec<([u8; 20], u64)> {
        self.list(|t| (t.fixed(), t.n()))
    }

    fn signature(&mut self) -> BlockSignature {
        BlockSignature { limbs: self.words(), recovery: self.n() }
    }

    fn quorum(&mut self) -> QuorumWire {
        QuorumWire { fields: self.words(), hash: self.fixed(), votes: self.list(|t| (t.fixed(), t.signature())) }
    }

    fn timeout(&mut self) -> TimeoutWire {
        TimeoutWire {
            field: self.n(),
            quorum: self.quorum(),
            votes: self.list(|t| (t.fixed(), t.n(), t.signature())),
        }
    }

    fn header(&mut self) -> BlockHeaderWire {
        BlockHeaderWire {
            address: self.fixed(),
            hashes: self.list(|t| t.fixed()),
            packed_date: self.n(),
            second_of_day: self.n(),
            nanoseconds: self.n(),
            parent: match self.n() {
                0u8 => BlockParentWire::Quorum(self.quorum()),
                _ => BlockParentWire::Timeout { certificate: self.timeout(), extra: self.some(Self::quorum) },
            },
        }
    }

    fn block(&mut self) -> BlockWire {
        BlockWire {
            signature: self.signature(),
            header: self.header(),
            commit_proof: self.some(|t| CommitProofWire {
                signature: t.signature(),
                header: t.header(),
                quorum: t.quorum(),
            }),
        }
    }

    fn status(&mut self) -> StatusWire {
        StatusWire {
            sender: self.fixed(),
            word_78: self.n(),
            word_a4: self.n(),
            signed_80: self.n(),
            word_88: self.n(),
            snapshot: self.some(|t| SnapshotWire {
                map_and_set: t.some(|t| (t.pairs(), t.keys())),
                addresses: t.some(Self::keys),
                values: t.pairs(),
            }),
        }
    }

    fn frame(&mut self) -> ForwardFrame {
        ForwardFrame {
            origin: self.fixed(),
            body: match self.n() {
                0u8 => Body::Opaque(self.bytes()),
                1 => Body::Timeout(self.timeout()),
                2 => Body::Header(self.signature(), Box::new(self.header())),
                3 => Body::Vote(self.signature(), self.fixed(), self.words(), self.fixed()),
                4 => Body::TimeoutVote(self.signature(), self.fixed(), self.words(), self.quorum()),
                5 => Body::Status(self.signature(), self.status()),
                6 => Body::Pair(self.signature(), self.fixed(), self.fixed(), self.n(), self.n()),
                tag => panic!("frame tag {tag}"),
            },
        }
    }

    fn dated(&mut self) -> DatedRow {
        DatedRow { address: self.fixed(), packed_date: self.n(), second_of_day: self.n(), nanoseconds: self.n() }
    }

    fn attachment(&mut self) -> Attachment {
        Attachment { id: self.fixed(), bytes: self.bytes().into() }
    }

    fn response(&mut self) -> GossipResponse {
        match [self.n::<u8>(), self.n()] {
            [0, 0] => GossipResponse::ClientBlocks(Ok(
                self.list(|t| ClientWire { block: t.block(), attachments: t.list(Self::attachment) })
            )),
            [0, 1] => GossipResponse::ClientBlocks(Err(match self.n() {
                index @ (1 | 5 | 6) => ClientBlocksErrorWire::Pair { index, fields: self.words() },
                tag => ClientBlocksErrorWire::Unit(tag),
            })),
            [1, tree] => {
                let rows = self.list(|t| Peer { key: t.fixed(), value: t.n(), flag: t.n::<u8>() == 1 });
                GossipResponse::Addresses(if tree == 1 {
                    PeerSet::Tree(rows.into_iter().map(|p| (p.key, (p.value, p.flag))).collect())
                } else {
                    PeerSet::Small(rows.into())
                })
            }
            [2, some] => GossipResponse::Status(
                (some == 1).then(|| GossipStatusWire { fields: self.words(), round: self.some(Self::n) }),
            ),
            other => panic!("response {other:?}"),
        }
    }

    fn attachment_row(&mut self) -> AttachmentRow {
        AttachmentRow {
            fixed: self.fixed(),
            signature: self.signature(),
            header: self.header(),
            attachments: self.list(Self::attachment),
        }
    }
}

/// Give `check` the Rust value of one row; its return value is passed on.
fn with_value<T>(entry: &str, value: &str, check: impl Fn(&dyn Row) -> T) -> T {
    let mut t = Tokens(value.split_whitespace());
    let t = &mut t;
    if entry == "0x5822c50" {
        return check(&t.block());
    }
    if entry == "0x5822f70" {
        return check(&t.response());
    }
    if entry == "0x5823750" {
        let frame = t.frame();
        assert!(t.0.next().is_none());
        return check(&frame);
    }
    type Rows = [AttachmentRow];
    fn plain<T>(e: Envelope12<'_, (), (), ()>, check: impl Fn(&dyn Row) -> T) -> T {
        check(&e)
    }
    match t.n() {
        0u8 => {
            let e: Envelope12<'_, _, (), ()> = Envelope12::V0(&t.frame());
            check(&e)
        }
        1 => plain(Envelope12::V1(&t.bytes()), check),
        2 => {
            let (number, fixed) = (t.n(), t.fixed());
            let rows: &Rows = &t.list(Tokens::attachment_row);
            let e: Envelope12<'_, (), (), _> = Envelope12::V2 { number, fixed: &fixed, rows };
            check(&e)
        }
        3 => plain(Envelope12::V3 { number: t.n(), fixed: &t.fixed() }, check),
        4 => {
            let scalar_at90 = t.n();
            let rows = t.list(|t| SetRow { word: t.n(), keys: t.keys() });
            let groups = t.list(|t| GroupRow { word: t.n(), values: t.pairs(), keys: t.keys() });
            let keys = t.keys();
            let kind: u8 = t.n();
            let dated = if kind == 0 { Vec::new() } else { t.list(Tokens::dated) };
            let tail = RecordTail { first: t.keys(), second: t.keys(), word: t.n(), flag: t.n() };
            let record = StateRecord {
                scalar_at90,
                rows: &rows,
                field_at18: &groups,
                field_at98: &keys,
                optional: match kind {
                    0 => None,
                    1 => Some(PresentPayload::At30(&dated)),
                    _ => Some(PresentPayload::At38(&dated)),
                },
                tail_at50: &tail,
            };
            let e: Envelope12<'_, (), _, ()> = Envelope12::V4(&record);
            check(&e)
        }
        5 => plain(Envelope12::V5, check),
        6 => plain(Envelope12::V6, check),
        7 => plain(Envelope12::V7, check),
        8 => plain(Envelope12::V8, check),
        9 => plain(Envelope12::V9 { number: t.n(), fixed: &t.fixed() }, check),
        10 => plain(Envelope12::V10 { number: t.n(), fixed: &t.fixed() }, check),
        11 => plain(Envelope12::V11(t.fixed()), check),
        tag => panic!("envelope tag {tag}"),
    }
}

/// What the tests need from any encodable value.
trait Row {
    fn output(&self) -> (Vec<u8>, u64);
    /// Status and bytes counted when only `room` more fit in the counter.
    fn stop(&self, room: u64) -> (&'static str, u64);
}

impl<T: Encode> Row for T {
    fn output(&self) -> (Vec<u8>, u64) {
        (encode_to_vec(self, standard()).unwrap(), encode_size(self, standard()).unwrap())
    }

    fn stop(&self, room: u64) -> (&'static str, u64) {
        let mut e = EncoderImpl::new(SizeWriter::with_initial(u64::MAX - room), standard());
        let status = match self.encode(&mut e) {
            Ok(()) => "ok",
            Err(EncodeError::Other("size overflow")) => "overflow",
            Err(other) => panic!("{other:?}"),
        };
        (status, e.into_writer().bytes_written - (u64::MAX - room))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn sized_encoders_match_node115() {
    let rows: Vec<Vec<&str>> = table!("vectors.tsv").map(|l| l.split('\t').collect()).collect();
    for f in &rows {
        with_value(f[1], f[2], |v| {
            let (out, size) = v.output();
            assert_eq!(hex(&out), f[3], "case {}", f[0]);
            assert_eq!(size, out.len() as u64);
        });
    }
    let mut runs = 0;
    for line in table!("overflow.tsv") {
        let f: Vec<&str> = line.split('\t').collect();
        let row = &rows[f[0].parse::<usize>().unwrap()];
        let (first, last) = f[1].split_once("..").unwrap();
        let check = |v: &dyn Row| {
            for room in first.parse().unwrap()..=last.parse().unwrap() {
                assert_eq!(v.stop(room), (f[2], f[3].parse().unwrap()), "case {} room {room}", f[0]);
            }
        };
        if row[1] == "0x5822c50" {
            check(&Tokens(row[2].split_whitespace()).block().commit_proof); // only 0x4e05490 takes a counter
        } else {
            with_value(row[1], row[2], check);
        }
        runs += last.parse::<usize>().unwrap() + 1 - first.parse::<usize>().unwrap();
    }
    assert_eq!((rows.len(), runs), (ROWS, RUNS));
}

#[test]
fn timestamps_match_node115() {
    let mut count = 0;
    for line in table!("times.tsv") {
        let f: Vec<&str> = line.split('\t').collect();
        let [packed_date, second_of_day, nanoseconds] = [0, 1, 2].map(|i| f[i].parse().unwrap());
        let row = DatedRow { address: [7; 20], packed_date, second_of_day, nanoseconds };
        let (out, size) = row.output();
        assert_eq!(hex(&out[20..]), f[3], "{line}");
        assert_eq!([f[4], f[5]].map(|n| n.parse::<u64>().unwrap() + 20), [size; 2], "{line}");
        // The header writes the same bytes after its address and hash count.
        let votes = Vec::new();
        let parent = BlockParentWire::Quorum(QuorumWire { fields: [0; 5], hash: [0; 32], votes });
        let hashes = Vec::new();
        let header = BlockHeaderWire { address: [7; 20], hashes, packed_date, second_of_day, nanoseconds, parent };
        let (whole, _) = header.output();
        assert_eq!(whole[21..].strip_suffix(&[0; 39][..]).unwrap(), &out[20..], "{line}");
        count += 1;
    }
    assert_eq!(count, 1248);
}

const ROWS: usize = 354;
const RUNS: usize = 16_083;
