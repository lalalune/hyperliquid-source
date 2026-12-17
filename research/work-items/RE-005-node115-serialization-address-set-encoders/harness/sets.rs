//! Node #115 encoders of a set of 20-byte keys (0x542d5a0) and of a record {integer, such a set} (0x542c880).
//! The set loop is a plain generic function of the library crate (lib.rs); this crate only instantiates it.
//! rebuild.py selects the instances by their type arguments.
use size_model::*;
use std::hint::black_box;

pub mod keys {
    use super::*;
    #[repr(C)]
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct Key(pub Bytes20<u8>);
    impl Encode for Key {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)?;
            Ok(())
        }
    }
    /// Forwards the result instead of returning a new `Ok(())`.
    #[repr(C)]
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct PlainKey(pub Bytes20<u8>);
    impl Encode for PlainKey {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)
        }
    }
}

pub mod numbers {
    use super::*;
    #[repr(C)]
    pub struct Number(pub usize);
    impl Encode for Number {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)?;
            Ok(())
        }
    }
    /// Negative control: forwards the result.
    #[repr(C)]
    pub struct PlainNumber(pub usize);
    impl Encode for PlainNumber {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)
        }
    }
}

pub mod entry {
    use super::{keys::*, numbers::*, *};

    #[inline(never)]
    pub fn set_plain(x: &Set<PlainKey>, e: &mut Buffer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn record(x: &Record<Number, Set<Key>>, e: &mut Buffer) -> Res {
        x.encode(e)
    }

    // Negative controls.
    #[inline(never)]
    pub fn set_key(x: &Set<Key>, e: &mut Buffer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn record_plain(x: &Record<PlainNumber, Set<Key>>, e: &mut Buffer) -> Res {
        x.encode(e)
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
        used::<Bytes20<u8>>();
        used::<keys::Key>();
        used::<keys::PlainKey>();
        used::<usize>();
        used::<[u8; 20]>();
    }
}

fn main() {
    for entry in [
        entry::set_plain as *const (),
        entry::record as *const (),
        entry::set_key as *const (),
        entry::record_plain as *const (),
    ] {
        black_box(entry);
    }
    uses::all();
}
