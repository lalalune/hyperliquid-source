#![forbid(unsafe_code)]
//! RE-005 node #115 0x4e05c10 (456 B): out-of-line decode of a boxed array of three 0x810-byte records. MIT.
//! Record layout ([u8; 2048] at +0, usize at +0x800 and +0x808) is the one #115 0x5968840 decodes; here its
//! decoder is an out-of-line stand-in reached by a relocated call, as in the target.
//! The array decode sits in its own module (arr); with the array literal written inside Records3::decode
//! the stack slots come out in a different order (negative control).

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use bincode_fork::*;

pub mod rec {
    use bincode_fork::*;

    /// Layout stand-in for the record decoded by #115 0x5968840 (names unknown).
    #[repr(C)]
    pub struct Record {
        pub bytes: [u8; 2048],
        pub first: usize,
        pub second: usize,
    }

    impl Decode for Record {
        /// Stand-in body; #115 calls 0x5968840 here.
        #[inline(never)]
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            let _ = std::hint::black_box(d.reader());
            Err(DecodeError::LimitExceeded)
        }
    }
}

pub mod arr {
    use super::rec::Record;
    use bincode_fork::*;

    pub fn decode_arr3<D: Decoder>(d: &mut D) -> Result<[Record; 3], DecodeError> {
        Ok([Record::decode(d)?, Record::decode(d)?, Record::decode(d)?])
    }
}

pub mod boxed {
    use super::arr::decode_arr3;
    use super::rec::Record;
    use bincode_fork::*;

    pub struct Records3(pub Box<[Record; 3]>);

    impl Decode for Records3 {
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            let t: [Record; 3] = decode_arr3(d)?;
            Ok(Records3(Box::new(t)))
        }
    }

    /// The compiled #115 window (0x4e05c10).
    #[inline(never)]
    pub fn decode_records3<D: Decoder>(d: &mut D) -> Result<Records3, DecodeError> {
        Records3::decode(d)
    }
}

type Dec = DecoderImpl<SliceReader<'static>, Configuration>;

fn main() {
    std::hint::black_box(boxed::decode_records3::<Dec> as fn(&mut Dec) -> Result<boxed::Records3, DecodeError>);
}
