//! Node #115 encoders of B-tree maps from a 20-byte key to a signature or a packed time.
//! The map loop is a plain generic function of the library crate (lib.rs); this crate only instantiates it.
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
    /// Negative control: forwards the result instead of returning a new `Ok(())`.
    #[repr(C)]
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct PlainKey(pub Bytes20<u8>);
    impl Encode for PlainKey {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)
        }
    }
    #[repr(C)]
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct InlineKey(pub [u8; 20]);
    impl Encode for InlineKey {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)
        }
    }
}

pub mod local {
    use super::*;
    /// The outlined array encoder instantiated outside the unit of the map loop, so its unused address argument stays.
    #[repr(C)]
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct LocalBytes(pub [u8; 20]);
    impl Encode for LocalBytes {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)
        }
    }
    #[repr(C)]
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct LocalKey(pub LocalBytes);
    impl Encode for LocalKey {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)?;
            Ok(())
        }
    }
    /// Stand-in for the registered packed time callees 0x4eca830 and 0x4eca960.
    pub struct Time(pub [u32; 3]);
    impl Encode for Time {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(&self.0);
            black_box(e as *mut E);
            varint_u64(e.writer(), black_box(1))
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

pub mod limbs {
    use super::*;
    /// A signature whose three fields are encoded in place, with outlined limb encoders.
    #[repr(C)]
    pub struct LimbSignature {
        pub r: Limbs<u64>,
        pub s: Limbs<u64>,
        pub v: u8,
    }
    impl Encode for LimbSignature {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            Fields { v: &self.v, r: self.r, s: self.s }.encode(e)
        }
    }
    #[repr(C)]
    pub struct LocalFields<'a> {
        pub r: Limbs<u64>,
        pub s: Limbs<u64>,
        pub v: &'a u8,
    }
    impl Encode for LocalFields<'_> {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.r.encode(e)?;
            self.s.encode(e)?;
            e.writer().write(&[*self.v])
        }
    }
    /// Negative control: the same fields through an `#[inline]` encoder of this crate.
    #[repr(C)]
    pub struct ViewSignature {
        pub r: Limbs<u64>,
        pub s: Limbs<u64>,
        pub v: u8,
    }
    impl Encode for ViewSignature {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            LocalFields { v: &self.v, r: self.r, s: self.s }.encode(e)
        }
    }
}

pub mod entry {
    use super::{keys::*, limbs::*, local::*, signature::Signature, *};

    #[inline(never)]
    pub fn tree_key_signature_buffer(x: &Tree<Key, Signature>, e: &mut Buffer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn tree_key_time_buffer(x: &Tree<Key, Time>, e: &mut Buffer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn tree_key_time_sizer(x: &Tree<Key, Time>, e: &mut Sizer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn tree_key_limbsignature_sizer(x: &Tree<Key, LimbSignature>, e: &mut Sizer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn tree_localkey_limbsignature_sizer(x: &Tree<LocalKey, LimbSignature>, e: &mut Sizer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn tree_inlinekey_limbsignature_refsizer(x: &Tree<InlineKey, LimbSignature>, e: &mut RefSizer<'_>) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn orderedtree_key_signature_buffer(x: &OrderedTree<Key, Signature>, e: &mut Buffer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn orderedtree_inlinekey_limbsignature_sizer(x: &OrderedTree<InlineKey, LimbSignature>, e: &mut Sizer) -> Res {
        x.encode(e)
    }

    // Negative controls.
    #[inline(never)]
    pub fn tree_plainkey_signature_buffer(x: &Tree<PlainKey, Signature>, e: &mut Buffer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn tree_key_viewsignature_sizer(x: &Tree<Key, ViewSignature>, e: &mut Sizer) -> Res {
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
        used::<Limbs<u64>>();
        used::<keys::Key>();
        used::<local::LocalBytes>();
        used::<local::LocalKey>();
        used::<local::Time>();
        used::<signature::Signature>();
        used::<limbs::ViewSignature>();
        used::<usize>();
        used::<[u8; 20]>();
        let mut b = Buffer { config: [0; 2], writer: VecWriter { inner: Vec::new() } };
        let _ = black_box(varint_u64_ordered(&mut b.writer, black_box(Endian::Big), 7));
        let mut s = Sizer { config: [0; 2], writer: SizeWriter { bytes_written: 0 } };
        let _ = black_box(varint_u64_ordered(&mut s.writer, black_box(Endian::Big), 7));
    }
}

fn main() {
    for entry in [
        entry::tree_key_signature_buffer as *const (),
        entry::tree_key_time_buffer as *const (),
        entry::tree_key_time_sizer as *const (),
        entry::tree_key_limbsignature_sizer as *const (),
        entry::tree_localkey_limbsignature_sizer as *const (),
        entry::tree_inlinekey_limbsignature_refsizer as *const (),
        entry::orderedtree_key_signature_buffer as *const (),
        entry::orderedtree_inlinekey_limbsignature_sizer as *const (),
        entry::tree_plainkey_signature_buffer as *const (),
        entry::tree_key_viewsignature_sizer as *const (),
    ] {
        black_box(entry);
    }
    uses::all();
}
