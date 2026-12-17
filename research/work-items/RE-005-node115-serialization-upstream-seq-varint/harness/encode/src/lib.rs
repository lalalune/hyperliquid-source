//! Clean-room element types (MIT) for upstream bincode 2.0.1 sequence encoders. All names are placeholders.
use bincode::enc::{write::SizeWriter, Encode, EncoderImpl};

pub mod sig {
    use bincode::enc::{Encode, Encoder};
    use bincode::error::EncodeError;

    #[derive(Clone, Copy)]
    pub struct U256(pub [u64; 4]);
    impl Encode for U256 {
        #[inline(always)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
            self.0.encode(e)
        }
    }

    /// 72 bytes; encoded through the out-of-line `(U256, U256, &u8)` tuple encoder, as #115 does.
    pub struct Sig {
        pub r: U256,
        pub s: U256,
        pub v: u8,
    }
    impl Encode for Sig {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
            (self.r, self.s, &self.v).encode(e)
        }
    }
}

pub mod wire {
    use bincode::enc::{Encode, Encoder};
    use bincode::error::EncodeError;

    /// 12-byte date/time stand-in; only its out-of-line call matters here.
    pub struct Dt {
        pub d: i32,
        pub s: u32,
        pub f: u32,
    }
    impl Encode for Dt {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
            (self.d as i64 * 86400 + self.s as i64).encode(e)?;
            self.f.encode(e)?;
            Ok(())
        }
    }
}

pub mod outer {
    use super::{sig::Sig, wire::Dt};
    use bincode::enc::{Encode, Encoder};
    use bincode::error::EncodeError;
    use std::collections::{BTreeMap, VecDeque};

    macro_rules! outer {
        ($n:ident, $t:ty) => {
            /// Gives the callers of one sequence encoder their own codegen unit.
            pub struct $n {
                pub flag: bool,
                pub q: $t,
                pub r: VecDeque<([u8; 20], Sig)>,
                pub m: BTreeMap<u64, Vec<u32>>,
                pub s: Option<String>,
            }
            impl Encode for $n {
                fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
                    self.flag.encode(e)?;
                    self.q.encode(e)?;
                    self.r.encode(e)?;
                    self.m.encode(e)?;
                    self.s.encode(e)?;
                    Ok(())
                }
            }
        };
    }
    outer!(Dated, VecDeque<([u8; 20], Dt)>);
    outer!(Signed, Vec<Sig>);
}

macro_rules! entry {
    ($size:ident, $vec:ident, $t:ty) => {
        #[no_mangle]
        pub extern "C" fn $size(o: &$t) -> usize {
            let mut enc = EncoderImpl::new(SizeWriter::default(), bincode::config::standard());
            match o.encode(&mut enc) {
                Ok(()) => enc.into_writer().bytes_written,
                Err(_) => 0,
            }
        }
        #[no_mangle]
        pub extern "C" fn $vec(o: &$t) -> usize {
            bincode::encode_to_vec(o, bincode::config::standard()).map(|v| v.len()).unwrap_or(0)
        }
    };
}
entry!(dated_size, dated_vec, outer::Dated);
entry!(signed_size, signed_vec, outer::Signed);
