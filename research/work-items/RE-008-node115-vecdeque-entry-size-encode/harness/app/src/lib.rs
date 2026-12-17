//! Clean-room harness (MIT) for two node #115 bincode-fork VecDeque encode instances:
//! 0x5828000 <VecDeque<Entry> as Encode>::encode with a SizeWriter encoder, and
//! 0x58272e0 <VecDeque<Item24> as Encode>::encode with a VecWriter encoder.
//! Observed in #115 for 0x5828000: 32-byte elements, a 20-byte field at +0 written as one
//! SizeWriter step, a 12-byte field at +0x14 encoded by the out-of-line 0x4eca960 (date/time
//! arithmetic: days-from-civil, *86400, zigzag varint, then a u32). For 0x58272e0: 24-byte
//! elements encoded by the out-of-line 0x5aaa630. Dt, Item24, Outer and Outer2 are placeholders;
//! Outer/Outer2 only give the callers their own CGU.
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

    pub struct Item24 { pub a: u64, pub b: u64, pub c: u64 }
    impl Encode for Item24 {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
            self.a.encode(e)?;
            self.b.encode(e)?;
            self.c.encode(e)?;
            Ok(())
        }
    }
}

pub mod outer {
    use super::wire::{Entry, Item24};
    use std::collections::{BTreeMap, VecDeque};

    #[derive(bincode::Encode)]
    pub struct Outer {
        pub flag: bool,
        pub q: VecDeque<Entry>,
        pub r: VecDeque<(u64, [u8; 20])>,
        pub m: BTreeMap<u64, Vec<u32>>,
        pub s: Option<String>,
    }

    #[derive(bincode::Encode)]
    pub struct Outer2 {
        pub flag: bool,
        pub p: VecDeque<Item24>,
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

#[no_mangle]
pub extern "C" fn outer2_vec(o: &outer::Outer2) -> usize {
    bincode::encode_to_vec(o, bincode::config::standard()).map(|v| v.len()).unwrap_or(0)
}
