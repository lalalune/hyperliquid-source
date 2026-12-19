#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::BTreeMap;
type Map<K, V> = Result<BTreeMap<K, V>, std::collections::VecDeque<(K, V)>>;
#[repr(C, align(8))]
pub struct Sig([u8; 65]);
type Addresses = Map<[u8; 20], Sig>;
#[repr(C)]
pub struct Set(Map<[u8; 32], Sig>, Addresses);
#[repr(C)]
pub struct Height(Map<[u8; 32], Set>, Option<[u8; 32]>);
#[repr(C)]
pub struct HistoryFields(String, Map<u64, Height>, [u64; 2]);
#[repr(transparent)]
pub struct History(std::mem::ManuallyDrop<HistoryFields>);
impl Drop for History {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: Private field, released only here and excluded from automatic drop.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
#[repr(C)]
pub struct VoteFields(Addresses, Addresses, [u8; 32]);
#[repr(transparent)]
pub struct Votes(std::mem::ManuallyDrop<VoteFields>);
impl Drop for Votes {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: Private field, released only here and excluded from automatic drop.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
#[repr(C)]
pub struct Quorum(u64, Votes);
type Times = Map<u64, [u32; 3]>;
#[repr(C)]
pub struct Tracker(History, Vec<Quorum>, Times, u64, Other, Tail);
const _: () = {
    assert!(size_of::<Tracker>() == 184 && align_of::<Tracker>() == 8);
    assert!(std::mem::offset_of!(Tracker, 1) == 72);
    assert!(std::mem::offset_of!(Tracker, 2) == 96);
    assert!(size_of::<(u64, Height)>() == 80);
    assert!(size_of::<Quorum>() == 104);
    assert!(std::mem::offset_of!(Quorum, 1) == 8);
    assert!(size_of::<(u64, [u32; 3])>() == 24);
};
#[unsafe(no_mangle)]
pub static DROP_TRACKER: unsafe fn(*mut Tracker) = std::ptr::drop_in_place::<Tracker>;

type It = std::collections::btree_map::IntoIter<u64, [u32; 3]>;
#[unsafe(no_mangle)]
pub fn step(it: &mut It) -> Option<(u64, [u32; 3])> {
    it.next()
}

// Trait order and grouping follow RE-002-node115-elf-root-visitors.
// The three external operations are comparison boundaries.
#[repr(transparent)]
pub struct Other(u64);
#[repr(C)]
pub struct Tail(u8, Option<[u8; 32]>);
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
field!(History, 0);
field!(Vec<Quorum>, 1);
field!(u64, 2);
field!(Times, 3);
field!(Other, 4);
field!(Tail, 5);
impl Visit for Tracker {
    fn visit(&self, out: &mut Node) -> u8 {
        group(
            out,
            &[
                &[&self.0],
                &[&self.1],
                &[&self.3],
                &[&self.2],
                &[&self.4],
                &[&self.5],
            ],
        )
    }
    fn children(&self) -> Node {
        let mut v = Vec::with_capacity(6);
        for _ in 0..6 {
            v.push(Node::Empty);
        }
        Node::Children(v)
    }
}
#[unsafe(no_mangle)]
pub fn descriptor(x: &Tracker) -> &dyn Visit {
    x
}
fn main() {
    std::hint::black_box((descriptor, step, DROP_TRACKER));
}
