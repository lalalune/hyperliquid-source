//! Borrowed wire projection of the two-pass batch at node #115 0x5823210.
//! Names describe fields on the wire. This does not model native enum layout.
use crate::{
    Encode, EncodeError, EncoderImpl, Writer,
    de::{BlockHeaderWire, BlockSignature, ClientWire, QuorumWire, TimeoutWire},
    enc::encode_to_vec_sized,
    forward::StatusWire,
    standard,
};

type Address = [u8; 20];

#[derive(Debug)]
pub enum Entry<'a> {
    Header(&'a BlockSignature, &'a BlockHeaderWire),
    Client(&'a ClientWire),
    Vote(&'a BlockSignature, Address, [u64; 5], [u8; 32], Address),
    TimeoutVote(&'a BlockSignature, Address, [u64; 3], &'a QuorumWire),
    Timeout(&'a TimeoutWire),
    Status(&'a BlockSignature, &'a StatusWire),
    Pair(&'a BlockSignature, Address, Address, u32, u64, Address),
    Bytes(&'a [u8]),
    NumberHash(u64, [u8; 32]),
}

impl Encode for Entry<'_> {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::Header(sig, header) => {
                e.write_u32(0)?;
                sig.encode(e)?;
                header.encode(e)
            }
            Self::Client(client) => {
                e.write_u32(1)?;
                client.encode(e)
            }
            Self::Vote(sig, sender, words, hash, extra) => {
                e.write_u32(2)?;
                sig.encode(e)?;
                e.write_bytes(sender)?;
                words.encode(e)?;
                e.write_bytes(hash)?;
                e.write_bytes(extra)
            }
            Self::TimeoutVote(sig, sender, words, quorum) => {
                e.write_u32(3)?;
                sig.encode(e)?;
                e.write_bytes(sender)?;
                words.encode(e)?;
                quorum.encode(e)
            }
            Self::Timeout(timeout) => {
                e.write_u32(4)?;
                timeout.encode(e)
            }
            Self::Status(sig, status) => {
                e.write_u32(5)?;
                sig.encode(e)?;
                status.encode(e)
            }
            Self::Pair(sig, a, b, x, y, extra) => {
                e.write_u32(6)?;
                sig.encode(e)?;
                e.write_bytes(a)?;
                e.write_bytes(b)?;
                e.write_u32(*x)?;
                e.write_u64(*y)?;
                e.write_bytes(extra)
            }
            Self::Bytes(bytes) => {
                e.write_u32(7)?;
                bytes.encode(e)
            }
            Self::NumberHash(number, hash) => {
                e.write_u32(8)?;
                e.write_u64(*number)?;
                e.write_bytes(hash)
            }
        }
    }
}

/// Size the complete batch before allocating its standard-format output.
pub fn encode(entries: &[Entry<'_>]) -> Result<Vec<u8>, EncodeError> {
    struct Batch<'a>(&'a [Entry<'a>]);
    impl Encode for Batch<'_> {
        fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
            e.write_usize(self.0.len())?;
            for entry in self.0 {
                entry.encode(e)?;
            }
            Ok(())
        }
    }
    encode_to_vec_sized(&Batch(entries), standard())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::de::{BlockParentWire, BlockWire};

    #[test]
    fn count_length_and_number_are_compact() {
        assert_eq!(encode(&[]).unwrap(), [0]);
        let entries = (0..251).map(|_| Entry::Bytes(&[])).collect::<Vec<_>>();
        assert_eq!(
            encode(&entries).unwrap(),
            [&[251, 251, 0][..], &[7, 0].repeat(251)].concat()
        );
        let bytes = [255; 251];
        let entries = [Entry::Bytes(&bytes), Entry::NumberHash(65536, [19; 32])];
        let expected = [
            &[2, 7, 251, 251, 0][..],
            &bytes,
            &[8, 252, 0, 0, 1, 0],
            &[19; 32],
        ]
        .concat();
        assert_eq!(encode(&entries).unwrap(), expected);
    }

    fn signature() -> BlockSignature {
        BlockSignature {
            limbs: [1, 2, 3, 4, 5, 6, 7, 8],
            recovery: 9,
        }
    }

    fn quorum() -> QuorumWire {
        QuorumWire {
            fields: [11; 5],
            hash: [12; 32],
            votes: vec![],
        }
    }

    #[test]
    fn signed_records_and_trailing_addresses() {
        let sig = signature();
        let q = quorum();
        let t = TimeoutWire {
            field: 16,
            quorum: quorum(),
            votes: vec![([17; 20], 18, signature())],
        };
        let status = StatusWire {
            sender: [19; 20],
            word_78: 20,
            word_a4: 21,
            signed_80: -1,
            word_88: 22,
            snapshot: None,
        };
        let entries = [
            Entry::Vote(&sig, [13; 20], [14; 5], [15; 32], [16; 20]),
            Entry::TimeoutVote(&sig, [23; 20], [24; 3], &q),
            Entry::Timeout(&t),
            Entry::Status(&sig, &status),
            Entry::Pair(&sig, [25; 20], [26; 20], 251, 252, [27; 20]),
        ];
        let s = &[1, 2, 3, 4, 5, 6, 7, 8, 9];
        let qc = [&[11; 5][..], &[12; 32], &[0]].concat();
        let expected = [
            &[5, 2][..],
            s,
            &[13; 20],
            &[14; 5],
            &[15; 32],
            &[16; 20],
            &[3],
            s,
            &[23; 20],
            &[24; 3],
            &qc,
            &[4, 16],
            &qc,
            &[1],
            &[17; 20],
            &[18],
            s,
            &[5],
            s,
            &[19; 20],
            &[20, 21, 1, 22, 0],
            &[6],
            s,
            &[25; 20],
            &[26; 20],
            &[251, 251, 0, 251, 252, 0],
            &[27; 20],
        ]
        .concat();
        assert_eq!(encode(&entries).unwrap(), expected);
    }

    #[test]
    fn header_and_client_have_distinct_suffixes() {
        let header = BlockHeaderWire {
            address: [7; 20],
            hashes: vec![],
            packed_date: crate::calendar::packed_date(719163),
            second_of_day: 0,
            nanoseconds: 0,
            parent: BlockParentWire::Quorum(quorum()),
        };
        let client = ClientWire {
            block: BlockWire {
                signature: signature(),
                header,
                commit_proof: None,
            },
            attachments: vec![],
        };
        let entries = [
            Entry::Header(&client.block.signature, &client.block.header),
            Entry::Client(&client),
        ];
        let common = [
            &[1, 2, 3, 4, 5, 6, 7, 8, 9][..],
            &[7; 20],
            &[0; 4],
            &[11; 5],
            &[12; 32],
            &[0],
        ]
        .concat();
        assert_eq!(
            encode(&entries).unwrap(),
            [&[2, 0][..], &common, &[1], &common, &[0, 0]].concat()
        );
    }
}
