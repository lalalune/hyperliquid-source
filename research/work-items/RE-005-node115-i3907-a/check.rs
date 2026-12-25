#![forbid(unsafe_code)]
mod row;
use bincode_fork::{
    de::{BlockHeaderWire, BlockParentWire, BlockSignature, QuorumWire},
    wire_compat::attachment_reader::Attachment,
    *,
};
use row::{Message, Row};
use std::io::{self, BufRead};

// Capture the first refused reserve without asking the host allocator to fail.
struct Sink {
    bytes: Vec<u8>,
    capacity: usize,
    request: usize,
}
impl Writer for Sink {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        assert_eq!(self.request, 0);
        let required = self.bytes.len() + bytes.len();
        if required > self.capacity {
            self.request = required.max(self.capacity * 2).max(8);
            return Err(EncodeError::Other("reserve refused"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
}

fn fixture(i: u8, n: usize) -> Row {
    let attachments = if i % 2 == 0 {
        vec![
            Attachment {
                id: [0x61; 32],
                bytes: Vec::new().into(),
            },
            Attachment {
                id: [0x62; 32],
                bytes: (0..n).map(|k| k as u8).collect::<Vec<_>>().into(),
            },
        ]
    } else {
        vec![]
    };
    Row {
        fixed: [0x10 + i; 32],
        signature: BlockSignature {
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
        },
        header: BlockHeaderWire {
            address: [0x20 + i; 20],
            hashes: vec![[0x31; 32]; i as usize],
            packed_date: 16138266,
            second_of_day: 125,
            nanoseconds: 251,
            parent: BlockParentWire::Quorum(QuorumWire {
                fields: [1, 2, 3, 4, 5],
                hash: [0x50 + i; 32],
                votes: vec![],
            }),
        },
        attachments,
    }
}

fn main() {
    for input in io::stdin().lock().lines() {
        let args: Vec<usize> = input
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [number, count, n, capacity]: [usize; 4] = args.try_into().unwrap();
        let rows: Vec<_> = (0..count)
            .map(|i| fixture(i.try_into().unwrap(), n))
            .collect();
        let msg = Message {
            number,
            fixed: &[0xab; 32],
            rows: &rows,
        };
        let full = encode_to_vec(&msg, standard()).unwrap();
        let mut sink = Sink {
            bytes: vec![0xca, 0xfe],
            capacity,
            request: 0,
        };
        let result = msg.encode(&mut EncoderImpl::new(&mut sink, standard()));
        assert_eq!(result.is_ok(), sink.request == 0);
        assert_eq!(&sink.bytes[2..], &full[..sink.bytes.len() - 2]);
        if result.is_ok() {
            assert_eq!(full.len() + 2, sink.bytes.len());
        }
        print!("{} {} ", sink.request, sink.bytes.len());
        for b in sink.bytes {
            print!("{b:02x}");
        }
        println!();
    }
}
