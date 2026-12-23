//! Node #115 encoders of block records into a vector: 0x2702610, 0x5b56e10, 0x4fb65f0, 0x4fb5fb0 and 0x5b571f0.
//! Type and field names are placeholders.
use size_model::*;
use std::hint::black_box;
use std::sync::Arc;

pub mod signature {
    use super::*;
    /// Stand-in for the separately registered callee 0x59681d0; only its call interface is modelled.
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

pub mod stand_ins {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    macro_rules! stand_in {
        ($(#[$doc:meta])* $name:ident, $field:ty) => {
            $(#[$doc])*
            #[repr(C)]
            pub struct $name(pub $field);
            impl Encode for $name {
                #[inline(never)]
                fn encode<E: Encoder>(&self, e: &mut E) -> Res {
                    black_box(&self.0);
                    black_box(e as *mut E);
                    varint_u64(e.writer(), black_box(1))
                }
            }
        };
    }
    stand_in!(/** Callee 0x2455520. */ Tree, BTreeMap<u64, u64>);
    stand_in!(/** Callee 0x24e84c0. */ QueueA, VecDeque<u64>);
    stand_in!(/** Callee 0x24e8690. */ QueueB, VecDeque<u32>);
    stand_in!(/** Callee 0x5967060, 0x130 bytes. */ Block, [u64; 38]);
    stand_in!(/** Callee 0x4e055d0. */ Commit, [u64; 4]);
    stand_in!(/** Callee 0x5b56e10, seen from its callers. */ Transactions, Vec<u64>);
}

pub mod records {
    use super::{signature::Signature, stand_ins::*, *};
    #[repr(C)]
    pub struct Hash(pub [u8; 32]);
    impl Encode for Hash {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)
        }
    }
    /// 0x2702610.
    #[repr(C)]
    pub struct RowsPair {
        pub a: Rows<QueueA, Tree>,
        pub b: Rows<QueueB, Tree>,
        pub hash: Hash,
    }
    impl Encode for RowsPair {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.hash.encode(e)?;
            self.a.encode(e)?;
            self.b.encode(e)?;
            Ok(())
        }
    }
    /// First field of 0x4fb65f0.
    #[repr(C)]
    pub struct CommittedBlock {
        pub block: Block,
        pub signature: Signature,
        pub commit: Commit,
    }
    impl Encode for CommittedBlock {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.signature.encode(e)?;
            self.block.encode(e)?;
            self.commit.encode(e)?;
            Ok(())
        }
    }
    #[repr(C)]
    pub struct SignedBlock {
        pub block: Block,
        pub signature: Signature,
    }
    impl Encode for SignedBlock {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.signature.encode(e)?;
            self.block.encode(e)?;
            Ok(())
        }
    }
    macro_rules! hashed {
        ($(#[$doc:meta])* $name:ident, $hash:ty) => {
            $(#[$doc])*
            #[repr(C)]
            pub struct $name {
                pub signed: SignedBlock,
                pub transactions: Transactions,
                pub hash: $hash,
            }
            impl Encode for $name {
                fn encode<E: Encoder>(&self, e: &mut E) -> Res {
                    self.hash.encode(e)?;
                    self.signed.encode(e)?;
                    self.transactions.encode(e)?;
                    Ok(())
                }
            }
        };
    }
    hashed!(/** Element of 0x4fb5fb0, 0x1b0 bytes. */ HashedBlock, Bytes32<u8>);
    hashed!(/** Negative control: the hash encoder returns a new `Ok(())`. */ NewResultBlock, NewResult);
    #[repr(C)]
    pub struct NewResult(pub Bytes32<u8>);
    impl Encode for NewResult {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)?;
            Ok(())
        }
    }
    macro_rules! full {
        ($(#[$doc:meta])* $name:ident, $body:ty) => {
            $(#[$doc])*
            #[repr(C)]
            pub struct $name {
                pub signed: SignedBlock,
                pub body: $body,
            }
            impl Encode for $name {
                #[inline]
                fn encode<E: Encoder>(&self, e: &mut E) -> Res {
                    self.signed.encode(e)?;
                    self.body.encode(e)?;
                    Ok(())
                }
            }
        };
    }
    full!(/** Element of 0x5b571f0, 0x190 bytes. */ FullBlock, Vec<Arc<Vec<u8>>>);
    full!(/** Negative control: the body is one byte vector. */ FlatBlock, Vec<u8>);
}

pub mod entry {
    use super::{records::*, stand_ins::*, *};
    #[inline(never)]
    pub fn rows_pair(x: &RowsPair, e: &mut Buffer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn transactions(x: &Vec<Record<Bytes32<u8>, Arc<Vec<u8>>>>, e: &mut Buffer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn block_message(x: &Record<Arc<CommittedBlock>, Arc<Transactions>>, e: &mut Buffer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn slice_blocks(x: &[HashedBlock], e: &mut Buffer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn vec_blocks(x: &Vec<FullBlock>, e: &mut Buffer) -> Res {
        x.encode(e)
    }

    // Negative controls.
    #[inline(never)]
    pub fn neg_slice_blocks_new_result(x: &[NewResultBlock], e: &mut Buffer) -> Res {
        x.encode(e)
    }
    #[inline(never)]
    pub fn neg_vec_blocks_flat(x: &Vec<FlatBlock>, e: &mut Buffer) -> Res {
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
        used::<Bytes32<u8>>();
        used::<signature::Signature>();
        used::<stand_ins::Tree>();
        used::<stand_ins::QueueA>();
        used::<stand_ins::QueueB>();
        used::<stand_ins::Block>();
        used::<stand_ins::Commit>();
        used::<stand_ins::Transactions>();
        used::<usize>();
        used::<Vec<u8>>();
        used::<Record<usize, usize>>();
    }
}

#[inline(never)]
fn tail_probe(a: Box<u64>) -> u64 {
    *std::hint::black_box(a) + 1
}
fn main() {
    std::hint::black_box(tail_probe as fn(Box<u64>) -> u64);
    for entry in [
        entry::rows_pair as *const (),
        entry::transactions as *const (),
        entry::block_message as *const (),
        entry::slice_blocks as *const (),
        entry::vec_blocks as *const (),
        entry::neg_slice_blocks_new_result as *const (),
        entry::neg_vec_blocks_flat as *const (),
    ] {
        black_box(entry);
    }
    uses::all();
}
