//! Node #115 encoders of a deque of 0x60-byte elements, 20 bytes at +0 and a signature at +0x18, for three
//! writer and callee combinations: 0x5827930, 0x5827ae0, 0x5827110, 0x5827760, 0x24e84c0 and 0x24e8690.
//!
//! The loops use an iterator adaptor that changes nothing at run time (`take_while` with a true predicate, or
//! `peekable` without a peek). It only orders the slice cursors as in the target; it is not recovered source.
use size_model::*;
use std::collections::VecDeque;
use std::hint::black_box;

pub mod address {
    use super::*;
    #[repr(C)]
    pub struct Address(pub [u8; 20]);
    impl Encode for Address {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)?;
            Ok(())
        }
    }
}

pub mod outlined {
    use super::*;
    /// Outlined array encoder, as the separately registered callee 0x2787fd0.
    #[repr(C)]
    pub struct Outlined(pub [u8; 20]);
    impl Encode for Outlined {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)
        }
    }
}

pub mod signature {
    use super::*;
    /// Stand-in for the separately registered callees 0x5967f70, 0x59681d0 and 0x2cd80f0; only its call interface is modelled.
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
}

pub mod entry {
    use super::*;
    use super::{address::Address, outlined::Outlined, signature::Signature};

    #[no_mangle]
    #[inline(never)]
    pub fn size_deque(x: &VecDeque<(Address, Signature)>, e: &mut Sizer) -> Res {
        length(e, x.len())?;
        for item in x.iter().take_while(|_| true) {
            item.encode(e)?;
        }
        Ok(())
    }
    #[no_mangle]
    #[inline(never)]
    pub fn vec_deque(x: &VecDeque<(Address, Signature)>, e: &mut Buffer) -> Res {
        length(e, x.len())?;
        for item in x.iter().take_while(|_| true) {
            item.encode(e)?;
        }
        Ok(())
    }
    #[no_mangle]
    #[inline(never)]
    pub fn ordered_deque_peek(x: &VecDeque<(Outlined, Signature)>, e: &mut Buffer) -> Res {
        length_ordered(e, x.len())?;
        for item in x.iter().peekable() {
            item.encode(e)?;
        }
        Ok(())
    }
    #[no_mangle]
    #[inline(never)]
    pub fn ordered_deque_take(x: &VecDeque<(Outlined, Signature)>, e: &mut Buffer) -> Res {
        length_ordered(e, x.len())?;
        for item in x.iter().take_while(|_| true) {
            item.encode(e)?;
        }
        Ok(())
    }

    // Negative controls.
    #[no_mangle]
    #[inline(never)]
    pub fn neg_size_deque_plain(x: &VecDeque<(Address, Signature)>, e: &mut Sizer) -> Res {
        length(e, x.len())?;
        for item in x.iter() {
            item.encode(e)?;
        }
        Ok(())
    }
    #[no_mangle]
    #[inline(never)]
    pub fn neg_size_deque_peek(x: &VecDeque<(Address, Signature)>, e: &mut Sizer) -> Res {
        length(e, x.len())?;
        for item in x.iter().peekable() {
            item.encode(e)?;
        }
        Ok(())
    }
    #[no_mangle]
    #[inline(never)]
    pub fn neg_vec_deque_plain(x: &VecDeque<(Address, Signature)>, e: &mut Buffer) -> Res {
        length(e, x.len())?;
        for item in x.iter() {
            item.encode(e)?;
        }
        Ok(())
    }
    #[no_mangle]
    #[inline(never)]
    pub fn neg_vec_deque_peek(x: &VecDeque<(Address, Signature)>, e: &mut Buffer) -> Res {
        length(e, x.len())?;
        for item in x.iter().peekable() {
            item.encode(e)?;
        }
        Ok(())
    }
    #[no_mangle]
    #[inline(never)]
    pub fn neg_ordered_deque_plain(x: &VecDeque<(Outlined, Signature)>, e: &mut Buffer) -> Res {
        length_ordered(e, x.len())?;
        for item in x.iter() {
            item.encode(e)?;
        }
        Ok(())
    }
}

/// References from another module, as the inner encoders have in a program that uses them in several places.
pub mod uses {
    use super::*;
    fn used<T: Encode>() {
        black_box(<T as Encode>::encode::<Sizer> as fn(&T, &mut Sizer) -> Res);
        black_box(<T as Encode>::encode::<Buffer> as fn(&T, &mut Buffer) -> Res);
    }
    #[inline(never)]
    pub fn all() {
        used::<address::Address>();
        used::<outlined::Outlined>();
        used::<signature::Signature>();
        used::<(address::Address, signature::Signature)>();
        used::<(outlined::Outlined, signature::Signature)>();
        used::<usize>();
        used::<[u8; 20]>();
        let mut b = Buffer { config: [0; 2], writer: VecWriter { inner: Vec::new() } };
        let _ = black_box(varint_u64_ordered(&mut b.writer, black_box(Endian::Big), 7));
    }
}

fn main() {
    for entry in [
        entry::size_deque as *const (),
        entry::vec_deque as *const (),
        entry::ordered_deque_peek as *const (),
        entry::ordered_deque_take as *const (),
        entry::neg_size_deque_plain as *const (),
        entry::neg_size_deque_peek as *const (),
        entry::neg_vec_deque_plain as *const (),
        entry::neg_vec_deque_peek as *const (),
        entry::neg_ordered_deque_plain as *const (),
    ] {
        black_box(entry);
    }
    uses::all();
}
