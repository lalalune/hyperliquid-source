#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{BTreeSet, VecDeque};
type Address = [u8; 20];
type Time = (std::num::NonZeroI32, u32, u32);
struct User(Address);
struct MainAgent(Option<Time>, Address);
struct ExtraAgent(String, Option<Time>, Address);
struct SeqMap<K, V>(indexmap::IndexMap<K, V>);
pub struct AgentTracker {
    main: SeqMap<User, MainAgent>,
    extra: SeqMap<User, Extras>,
    reverse: SeqMap<Address, User>,
    nonces: SeqMap<Address, VecDeque<u64>>,
    pending: SeqMap<User, BTreeSet<(Address, Time)>>,
}
const _: () = assert!(size_of::<AgentTracker>() == 360);
const _: () = {
    assert!(size_of::<MainAgent>() == 32 && size_of::<ExtraAgent>() == 56);
    assert!(std::mem::offset_of!(AgentTracker, pending) == 288);
};
// Same root interface as RE-009-abci-tracker-drop. The group and map
// methods stop at external calls. No executable probe is required.
pub enum Node {
    Children(Vec<Node>),
    Leaf,
    Empty,
}
pub trait Visit {
    fn visit(&self, out: &mut Node) -> u8;
    fn children(&self) -> Node;
}
unsafe extern "Rust" {
    safe fn sink(out: &mut Node, parts: &[&[&dyn Visit]]) -> u8;
    safe fn field(value: *const (), id: usize, out: &mut Node) -> u8;
    safe fn empty(id: usize) -> Node;
}
#[inline(never)]
fn group<const N: usize>(out: &mut Node, parts: &[&[&dyn Visit]; N]) -> u8 {
    sink(out, parts)
}
macro_rules! field {
    ($t:ty,$id:literal) => {
        impl Visit for $t {
            fn visit(&self, out: &mut Node) -> u8 {
                field(std::ptr::from_ref(self).cast(), $id, out)
            }
            fn children(&self) -> Node {
                empty($id)
            }
        }
    };
}

field!(SeqMap<User,MainAgent>,0);
field!(SeqMap<User,Extras>,1);
field!(SeqMap<Address,User>,2);
field!(SeqMap<Address,VecDeque<u64>>,3);
field!(SeqMap<User,BTreeSet<(Address, Time)>>,4);
impl Visit for AgentTracker {
    fn visit(&self, out: &mut Node) -> u8 {
        group(
            out,
            &[
                &[&self.main],
                &[&self.extra],
                &[&self.reverse],
                &[&self.nonces],
                &[&self.pending],
            ],
        )
    }
    fn children(&self) -> Node {
        let mut v = Vec::with_capacity(5);
        for _ in 0..5 {
            v.push(Node::Empty);
        }
        Node::Children(v)
    }
}
#[unsafe(no_mangle)]
pub fn descriptor(x: &AgentTracker) -> &dyn Visit {
    x
}
fn main() {
    std::hint::black_box(descriptor);
}
#[repr(C)]
struct Extras(std::mem::ManuallyDrop<Vec<ExtraAgent>>);
impl Drop for Extras {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            // SAFETY: Extras owns its Vec exclusively. Drop the live prefix
            // once, then return the allocation using its original pointer,
            // capacity and alignment. No elements are read after the slice
            // drop. ManuallyDrop suppresses a second Vec destructor.
            let data = self.0.as_mut_ptr();
            let len = self.0.len();
            std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(data, len));
            drop(Vec::from_raw_parts(data, 0, self.0.capacity()));
        }
    }
}
