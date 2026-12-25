// RE-010 #3917. Appended to the withdrawal collector's type declarations.
use std::collections::{BTreeMap, btree_map::IntoIter};
use std::hint::black_box;

// Layout only, as in RE-011-i3917-bridge-signature-trackers.
pub struct Signature([u64; 9]);

fn methods<K, V>() {
    black_box(IntoIter::<K, V>::next as *const ());
    black_box(IntoIter::<K, V>::next_back as *const ());
}

fn map<K, V>() {
    black_box(std::ptr::drop_in_place::<BTreeMap<K, V>> as *const ());
    methods::<K, V>();
}

fn root<K, V>() {
    black_box(std::ptr::drop_in_place::<IntoIter<K, V>> as *const ());
    methods::<K, V>();
}

const _: () = {
    assert!(size_of::<(Digest, Votes<Digest, NoVoter, ()>)>() == 96);
    assert!(size_of::<(Payload, Votes<Digest, Address, ()>)>() == 96);
    assert!(size_of::<(Payload, Votes<Digest, NoVoter, Signature>)>() == 96);
    assert!(size_of::<(Digest, Signature)>() == 104);
    assert!(size_of::<(NoVoter, Signature)>() == 72);
};

fn main() {
    root::<Digest, Votes<Digest, NoVoter, ()>>();
    root::<Payload, Votes<Digest, Address, ()>>();
    root::<Payload, Votes<Digest, NoVoter, Signature>>();
    map::<Digest, ()>();
    map::<NoVoter, ()>();
    map::<Address, ()>();
    map::<Digest, Signature>();
    map::<NoVoter, Signature>();
    // Extra monomorphizations for compiler context only.
    #[cfg(not(narrow))]
    {
        root::<Digest, (L1Map<Digest, Signature>, L1Map<Address, Signature>)>();
        root::<Address, (L1Map<Address, Signature>, L1Map<NoVoter, Signature>)>();
    }
}
