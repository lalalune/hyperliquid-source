//! Frozen from both #115 wrappers and the size/write pairs they call.
//! Only the Rust test executable runs. Growth refusal is isolated by the
//! existing allocator harness in a child when it would abort the process.
#[path = "support/growth.rs"]
pub mod growth;
#[path = "support/size.rs"]
mod size;

use bincode_fork::{
    ByteVec, Encode, EncoderImpl, SizeWriter,
    block_rows::{AttachmentRow, BlobRow, EnvelopeRows},
    de::{BlockHeaderWire, BlockParentWire, BlockSignature, QuorumWire, TimeoutWire},
    encode_size, encode_to_vec, standard,
    wire_compat::attachment_reader::Attachment,
};
use std::sync::Arc;

const CASES: &str =
    include_str!("../../../research/work-items/RE-005-i3907-pair23-A-block-rows/vectors.tsv");

fn signed_header(i: u8) -> (BlockSignature, BlockHeaderWire) {
    let signature = BlockSignature {
        limbs: [
            i.into(),
            250,
            251,
            65535,
            65536,
            4294967295,
            4294967296,
            u64::MAX,
        ],
        recovery: 255 - i,
    };
    let quorum = |byte| QuorumWire {
        fields: [1, 2, 3, 4, 5],
        hash: [byte; 32],
        votes: vec![],
    };
    let q = quorum(80 + i);
    let parent = if i == 0 {
        BlockParentWire::Quorum(q)
    } else {
        BlockParentWire::Timeout {
            certificate: TimeoutWire {
                field: 251,
                quorum: q,
                votes: vec![],
            },
            extra: (i == 2).then(|| quorum(0x71)),
        }
    };
    let header = BlockHeaderWire {
        address: [32 + i; 20],
        hashes: vec![[0x31; 32]; i as usize],
        packed_date: 16138266,
        second_of_day: 125,
        nanoseconds: 251,
        parent,
    };
    (signature, header)
}

fn payloads<T>(i: u8, shared: &Arc<T>, empty: &Arc<T>) -> Vec<Arc<T>>
where
    T: ?Sized,
{
    match i {
        0 => vec![empty.clone(), shared.clone()],
        1 => vec![],
        2 => vec![shared.clone()],
        _ => unreachable!(),
    }
}

fn compare<T: Encode>(row: &growth::Row<'_>, value: &T) {
    let f = &row.fields;
    let free: usize = f[5].parse().unwrap();
    let cap: usize = f[8].parse().unwrap();
    let length: usize = f[9].parse().unwrap();
    match f[0] {
        "wrap" if f[7] == "refused" => {
            let request = f[11].parse().unwrap();
            assert_eq!(encode_size(value, standard()).unwrap(), request as u64);
            row.refuse_initial(request, || encode_to_vec(value, standard()));
        }
        "wrap" => {
            assert_eq!(f[7], "ok");
            let expected = (0..f[10].len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&f[10][i..i + 2], 16).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(length, expected.len());
            assert_eq!(cap, length);
            assert_eq!(f[11], length.to_string());
            assert_eq!(encode_size(value, standard()).unwrap(), length as u64);
            let output = encode_to_vec(value, standard()).unwrap();
            assert_eq!(output.capacity(), cap);
            assert_eq!(output, expected);
        }
        "grow" => row.encode(2, free, 6, standard(), |enc| value.encode(enc)),
        "size" => {
            assert_eq!(cap, usize::MAX - free);
            let mut enc = EncoderImpl::new(SizeWriter::with_initial(cap as u64), standard());
            size::check(f[7], || value.encode(&mut enc));
            assert_eq!(enc.into_writer().bytes_written, length as u64);
        }
        _ => panic!("invalid mode"),
    }
}

#[test]
fn block_rows_match_both_node115_passes() {
    let mut lines = CASES.lines();
    assert_eq!(
        lines.next().unwrap(),
        "mode\tkind\trows\tbytes_per_blob\tnumber\tfree\trefuse\toutcome\tcapacity\tlength\thex\trequests"
    );
    assert_eq!(lines.clone().count(), 114);
    for row in growth::rows(lines) {
        let f = &row.fields;
        assert_eq!(f.len(), 12);
        if f[2] == "-1" {
            assert_eq!(&f[..2], ["wrap", "blob"]);
            compare(&row, &None::<Vec<BlobRow>>);
            continue;
        }
        let count: u8 = f[2].parse().unwrap();
        let size: usize = f[3].parse().unwrap();
        let bytes: Vec<u8> = (0..size).map(|j| j as u8).collect();
        match f[1] {
            "blob" => {
                let shared = Arc::new(ByteVec(bytes));
                let empty = Arc::new(ByteVec::default());
                let rows = (0..count)
                    .map(|i| {
                        let (signature, header) = signed_header(i);
                        BlobRow {
                            signature,
                            header,
                            blobs: payloads(i, &shared, &empty),
                        }
                    })
                    .collect::<Vec<_>>();
                if f[0] == "wrap" {
                    compare(&row, &Some(rows));
                } else {
                    // Sizer and growable writer receive just the inner vector.
                    compare(&row, &rows);
                }
            }
            "envelope" => {
                let shared: Arc<[u8]> = bytes.into();
                let empty = Arc::from([]);
                let rows = (0..count)
                    .map(|i| {
                        let (signature, header) = signed_header(i);
                        let attachments = payloads(i, &shared, &empty)
                            .into_iter()
                            .enumerate()
                            .map(|(j, bytes)| Attachment {
                                id: [97 + j as u8; 32],
                                bytes,
                            })
                            .collect();
                        AttachmentRow {
                            fixed: [16 + i; 32],
                            signature,
                            header,
                            attachments,
                        }
                    })
                    .collect::<Vec<_>>();
                compare(
                    &row,
                    &EnvelopeRows {
                        number: f[4].parse().unwrap(),
                        fixed: &[0xab; 32],
                        rows: &rows,
                    },
                );
            }
            _ => panic!("invalid row kind"),
        }
    }
}
