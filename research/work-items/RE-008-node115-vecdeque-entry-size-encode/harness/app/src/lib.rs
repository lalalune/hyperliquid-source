//! Clean-room harness (MIT) for node #115 0x5828000: bincode-fork
//! <VecDeque<Entry> as Encode>::encode with a size-counting encoder.
//! Observed in #115: 32-byte elements, a 20-byte field at +0 written as one 20-byte
//! SizeWriter step, a 12-byte field at +0x14 encoded by the out-of-line 0x4eca960
//! (date/time arithmetic: days-from-civil, *86400, zigzag varint, then a u32).
//! Names and the Outer stand-in are placeholders; Outer only gives the caller its own CGU.
use bincode::enc::{Encode, EncoderImpl, write::SizeWriter};

pub mod wire {
    use bincode::enc::{Encode, Encoder};
    use bincode::error::EncodeError;

    /// 12-byte date/time stand-in; its encode stays out of line, as 0x4eca960 does.
    pub struct Dt { pub d: i32, pub s: u32, pub f: u32 }
    impl Encode for Dt {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
            (self.d as i64 * 86400 + self.s as i64).encode(e)?;
            self.f.encode(e)?;
            Ok(())
        }
    }

    #[derive(bincode::Encode)]
    pub struct Entry { pub addr: [u8; 20], pub t: Dt }
}

pub mod outer {
    use super::wire::Entry;
    use std::collections::{BTreeMap, VecDeque};

    #[derive(bincode::Encode)]
    pub struct Outer {
        pub flag: bool,
        pub q: VecDeque<Entry>,
        pub r: VecDeque<(u64, [u8; 20])>,
        pub m: BTreeMap<u64, Vec<u32>>,
        pub s: Option<String>,
    }
}

#[no_mangle]
pub extern "C" fn outer_size(o: &outer::Outer) -> usize {
    let mut enc = EncoderImpl::new(SizeWriter::default(), bincode::config::standard());
    match o.encode(&mut enc) {
        Ok(()) => enc.into_writer().bytes_written,
        Err(_) => 0,
    }
}
