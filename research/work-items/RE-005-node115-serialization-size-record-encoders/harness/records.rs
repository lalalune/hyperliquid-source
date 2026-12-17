//! Node #115 0x5b3e300 (three chunks) and 0x58290f0 (signature, two 20-byte arrays, u32, usize), counted by `Sizer`.
//! Each record type has its own module, so a 16-unit build puts its encoder in its own codegen unit.
use size_model::*;
use std::hint::black_box;

pub mod chunk {
    use super::*;
    #[repr(C)]
    pub struct Chunk {
        pub bytes: [u8; 2048],
        pub first: usize,
        pub second: usize,
    }
    impl Encode for Chunk {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.first.encode(e)?;
            self.second.encode(e)?;
            self.bytes.encode(e)?;
            Ok(())
        }
    }
}

pub mod signature {
    use super::*;
    /// Stand-in for the separately registered callee 0x5967f70; only its call interface is modelled.
    #[repr(C)]
    pub struct View<'a> {
        pub r: [u64; 4],
        pub s: [u64; 4],
        pub v: &'a u8,
    }
    impl Encode for View<'_> {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box((self.r, self.s));
            varint_u64(e.writer(), black_box(1))?;
            e.writer().write(&[*self.v])
        }
    }
    #[repr(C)]
    pub struct Signature {
        pub r: [u64; 4],
        pub s: [u64; 4],
        pub v: u8,
    }
    impl Encode for Signature {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            View { v: &self.v, r: self.r, s: self.s }.encode(e)
        }
    }
    /// Negative control: the same view with its reference field evaluated last.
    #[repr(C)]
    pub struct SignatureRefLast(pub Signature);
    impl Encode for SignatureRefLast {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            View { r: self.0.r, s: self.0.s, v: &self.0.v }.encode(e)
        }
    }
}

pub mod body {
    use super::*;
    #[repr(C)]
    pub struct Body {
        pub number: usize,
        pub a: [u8; 20],
        pub b: [u8; 20],
        pub tag: u32,
    }
    impl Encode for Body {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.a.encode(e)?;
            self.b.encode(e)?;
            self.tag.encode(e)?;
            self.number.encode(e)?;
            Ok(())
        }
    }
}

pub mod entry {
    use super::*;
    use super::{body::Body, chunk::Chunk, signature::*};

    #[repr(C)]
    pub struct Chunks(pub Chunk, pub Chunk, pub Chunk);
    #[repr(C)]
    pub struct Signed<S> {
        pub signature: S,
        pub body: Body,
    }

    #[no_mangle]
    #[inline(never)]
    pub fn chunks(x: &Chunks, e: &mut Sizer) -> Res {
        x.0.encode(e)?;
        x.1.encode(e)?;
        x.2.encode(e)?;
        Ok(())
    }
    #[no_mangle]
    #[inline(never)]
    pub fn signed(x: &Signed<Signature>, e: &mut Sizer) -> Res {
        x.signature.encode(e)?;
        x.body.encode(e)?;
        Ok(())
    }

    #[no_mangle]
    #[inline(never)]
    pub fn neg_chunks_tail(x: &Chunks, e: &mut Sizer) -> Res {
        x.0.encode(e)?;
        x.1.encode(e)?;
        x.2.encode(e)
    }
    #[no_mangle]
    #[inline(never)]
    pub fn neg_signed_ref_last(x: &Signed<SignatureRefLast>, e: &mut Sizer) -> Res {
        x.signature.encode(e)?;
        x.body.encode(e)?;
        Ok(())
    }
}

/// References from another module, as the inner encoders have in a program that uses them in several places.
pub mod uses {
    use super::*;
    fn used<T: Encode>() {
        black_box(<T as Encode>::encode::<Sizer> as fn(&T, &mut Sizer) -> Res);
    }
    #[inline(never)]
    pub fn all() {
        used::<chunk::Chunk>();
        used::<signature::Signature>();
        used::<signature::SignatureRefLast>();
        used::<body::Body>();
        used::<u32>();
        used::<usize>();
        used::<[u8; 20]>();
        used::<[u8; 2048]>();
    }
}

fn main() {
    black_box(entry::chunks as *const ());
    black_box(entry::signed as *const ());
    black_box(entry::neg_chunks_tail as *const ());
    black_box(entry::neg_signed_ref_last as *const ());
    uses::all();
}
