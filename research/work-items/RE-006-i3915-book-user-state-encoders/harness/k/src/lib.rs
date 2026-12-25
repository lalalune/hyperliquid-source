//! Book user state written through its wire form. Layout model for node #115.
use l1map_ser::L1Map;
use serde::Serialize;
use std::collections::{BTreeSet, VecDeque};
use std::marker::PhantomData;

pub type Event = ([u64; 16], [u64; 9]);
pub type Legacy = ([u64; 16], [u64; 11]);

/// One user's book state. The market parameter only makes the code generic, as the two node copies suggest.
pub struct User<M> {
    pub b: BTreeSet<u64>,
    pub r: VecDeque<u64>,
    pub u: L1Map<u64, Event>,
    pub m: PhantomData<M>,
}

/// Whether the copy of the state is folded into its caller. The node has both forms.
pub trait Copies: Sized {
    fn copy(user: &User<Self>) -> User<Self>;
}

#[inline(always)]
fn fields<M>(user: &User<M>) -> User<M> {
    User { b: user.b.clone(), r: user.r.clone(), u: user.u.clone(), m: PhantomData }
}

/// Market marker for the codegen units where the node calls the copy.
pub struct Called<M>(PhantomData<M>);

impl<M> Copies for Called<M> {
    #[inline(never)]
    fn copy(user: &User<Self>) -> User<Self> {
        fields(user)
    }
}

/// Market marker for the codegen units where the node has the copy inside the writer.
pub struct Folded<M>(PhantomData<M>);

impl<M> Copies for Folded<M> {
    #[inline(always)]
    fn copy(user: &User<Self>) -> User<Self> {
        fields(user)
    }
}

impl<M: Copies> Clone for User<M> {
    #[inline]
    fn clone(&self) -> Self {
        M::copy(self)
    }
}

#[derive(Serialize)]
#[allow(non_snake_case)]
pub struct Wire<M> {
    pub b: BTreeSet<u64>,
    pub r: VecDeque<u64>,
    pub U: Option<L1Map<u64, Legacy>>,
    pub u: L1Map<u64, Event>,
    #[serde(skip)]
    pub m: PhantomData<M>,
}

impl<M> From<User<M>> for Wire<M> {
    #[inline(never)]
    fn from(x: User<M>) -> Self {
        // The node's conversion can unwind, and so must this stand-in: the callers' exception tables depend on it.
        assert!(!std::hint::black_box(false));
        let old = std::hint::black_box(None);
        Wire { b: x.b, r: x.r, U: old, u: x.u, m: x.m }
    }
}

impl<M: Copies> Serialize for User<M> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Wire::from(self.clone()).serialize(s)
    }
}
