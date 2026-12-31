// SPDX-License-Identifier: MIT
// Layout from consensus-identity-batch-18/source/messages.rs and
// consensus-writer-depth/cleanup.rs. N separates the two compiler instances.
use std::collections::{BTreeMap, VecDeque};
use std::mem::{size_of, ManuallyDrop};

type Address = [u8; 20];

#[repr(C)]
struct Signature<const N: usize>([u64; 8], u8);

enum Rows<V> {
    Ring(VecDeque<(Address, V)>),
    Tree(BTreeMap<Address, V>),
}

#[repr(C)]
struct Qc<const N: usize>(Rows<Signature<N>>, [u64; 5], [u8; 32]);

#[repr(C)]
struct Timeout<const N: usize>(Qc<N>, Rows<(u64, Signature<N>)>, u64);

enum Parent<const N: usize> {
    Simple(Qc<N>),
    Composite {
        tc: Timeout<N>,
        extra: Option<Qc<N>>,
    },
}

#[repr(C)]
struct Header<const N: usize>(Vec<[u64; 4]>, Middle<N>);

#[repr(C)]
struct Middle<const N: usize>(ManuallyDrop<Parent<N>>, [u64; 13]);

impl<const N: usize> Drop for Middle<N> {
    // Keep this call boundary when the compiler inlines the header cleanup.
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: Middle owns the initialized parent exclusively and never
        // takes or drops it elsewhere. The second field has no drop glue.
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}

const _: () = {
    assert!(size_of::<Qc<0>>() == 104);
    assert!(size_of::<Timeout<0>>() == 144);
    assert!(size_of::<Parent<0>>() == 248);
    assert!(size_of::<Header<0>>() == 376);
    assert!(size_of::<Header<4>>() == 376);
};

fn retain<const N: usize>() {
    use std::hint::black_box;
    use std::ptr::drop_in_place;

    black_box(drop_in_place::<Timeout<N>> as *const ());
    black_box(drop_in_place::<Option<Qc<N>>> as *const ());
    black_box(drop_in_place::<BTreeMap<Address, (u64, Signature<N>)>> as *const ());
    black_box(drain::<N> as *const ());
}

fn drain<const N: usize>(
    it: &mut std::collections::btree_map::IntoIter<Address, Signature<N>>,
) -> Option<(Address, Signature<N>)> {
    it.next()
}
