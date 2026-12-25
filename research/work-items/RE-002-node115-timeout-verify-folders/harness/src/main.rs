//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use d1_base::{verify_payload, weight, Payload, Signature, TimeoutPayload};
use rayon::iter::plumbing::{bridge_producer_consumer, Consumer, Folder, Producer, ProducerCallback, Reducer, UnindexedConsumer};
use rayon::prelude::*;
use std::collections::{BTreeMap, LinkedList, VecDeque};
use std::hint::black_box;
use std::vec::IntoIter;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Stand-ins for functions of the node that the harness only calls: the bodies are not modelled.
macro_rules! opaque {
    ($($name:ident $(<$l:lifetime>)? ($($a:ident: $t:ty),*) $(-> $r:ty)?;)*) => { $(
        #[inline(never)]
        pub fn $name $(<$l>)? ($($a: $t),*) $(-> $r)? {
            $(black_box(&$a);)*
            black_box(None).unwrap()
        }
    )* };
}
opaque! {
    first_fault(x: &u64) -> Option<Fault>;
}
/// Error stand-in: 72 bytes with a one-byte tag, 46 variants; variant 16 owns two strings, 19 and 32 own one. The names and the other
/// payloads are not known: only the size, the tag and the owning variants show in the code.
pub enum Fault {
    V0, V1, V2, V3, V4, V5([u64; 8]), V6([u8; 20]), V7, V8, V9, V10, V11, V12, V13, V14, V15, V16(String, String), V17, V18, V19(String), V20, V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31, V32(String), V33, V34, V35, V36, V37, V38, V39, V40, V41, V42, V43, V44, V45,
}
const _: () = assert!(size_of::<Fault>() == 72);
pub struct Vote {
    pub round: u64,
    pub signature: Signature,
}
pub struct Certificate {
    pub head: [u64; 17],
    pub round: u64,
}
pub enum Map<K, V> {
    Short(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// Check the signature of every timeout vote in parallel until the first error.
#[inline(never)]
pub fn verify(context: &[u64; 2], certificate: &Certificate, stakes: &u64, votes: &Map<[u8; 20], Vote>) -> Result<(), Fault> {
    let check = |(signer, vote): (&[u8; 20], &Vote)| {
        let Vote { round, signature } = vote;
        let round = *round;
        let body = TimeoutPayload::new(context, &certificate.round, round, signer);
        let payload = Payload::Timeout(Box::new(body));
        if verify_payload(&payload, signer, signature, stakes) { Ok(()) } else { Err(Fault::V9) }
    };
    match votes {
        Map::Short(v) => v.par_iter().map(|(k, x)| (k, x)).try_for_each(check),
        Map::Tree(v) => v.par_iter().try_for_each(check),
    }
}

/// Fillers: rayon_core::job, rayon_core::registry (both hold copies of the closures) and alloc::collections::linked_list get
/// larger than the unit that holds everything else.
#[inline(never)]
fn extra(a: u64, b: u64) -> (u64, u64) {
    rayon::join(move || weight::<1>(a), move || weight::<2>(b))
}
/// A one-item iterator with a long `#[inline]` driver: the unit of the module that calls the driver gets larger.
pub struct Long<T>(pub T, pub u64);
impl<T: Send> ParallelIterator for Long<T> {
    type Item = T;
    #[inline]
    fn drive_unindexed<C: UnindexedConsumer<T>>(self, c: C) -> C::Result {
        black_box(weight::<3>(self.1));
        // a second owner of the error's drop glue in the unit of rayon::iter::try_reduce
        drop(black_box(None::<Fault>));
        c.into_folder().consume(self.0).complete()
    }
}
/// Filler for the module that defines the closures: `<&F as FnMut>::call_mut` belongs to it.
#[inline(never)]
pub fn long_root(x: u64) -> u64 {
    weight::<6>(weight::<5>(weight::<4>(weight::<3>(x))))
}
/// Filler for the registry only: the thread spawner is called there.
#[inline(never)]
pub fn long_registry(x: u64) -> bool {
    rayon::ThreadPoolBuilder::new()
        .spawn_handler(move |t| {
            black_box(weight::<4>(weight::<3>(weight::<2>(weight::<1>(x)))));
            drop(t);
            Ok(())
        })
        .build()
        .is_ok()
}
/// Filler for rayon::iter::plumbing: the bridge helper holds a copy of the producer's functions.
pub struct LongProducer(u64);
impl Producer for LongProducer {
    type Item = u64;
    type IntoIter = std::option::IntoIter<u64>;
    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        Some(self.0).into_iter()
    }
    #[inline]
    fn split_at(self, i: usize) -> (Self, Self) {
        let x = weight::<4>(weight::<3>(weight::<2>(weight::<1>(self.0))));
        (LongProducer(i as u64), LongProducer(x - i as u64))
    }
}
pub struct Sink;
impl Consumer<u64> for Sink {
    type Folder = Sink;
    type Reducer = Sink;
    type Result = ();
    #[inline]
    fn split_at(self, _: usize) -> (Self, Self, Self) {
        (Sink, Sink, Sink)
    }
    #[inline]
    fn into_folder(self) -> Self {
        Sink
    }
    #[inline]
    fn full(&self) -> bool {
        false
    }
}
impl UnindexedConsumer<u64> for Sink {
    #[inline]
    fn split_off_left(&self) -> Self {
        Sink
    }
    #[inline]
    fn to_reducer(&self) -> Self {
        Sink
    }
}
impl Folder<u64> for Sink {
    type Result = ();
    #[inline]
    fn consume(self, x: u64) -> Self {
        black_box(x);
        self
    }
    #[inline]
    fn complete(self) {}
    #[inline]
    fn full(&self) -> bool {
        false
    }
}
impl Reducer<()> for Sink {
    #[inline]
    fn reduce(self, _: (), _: ()) {}
}
#[inline(never)]
pub fn long_bridge(x: u64) {
    bridge_producer_consumer(x as usize, LongProducer(x), Sink)
}
/// Fillers for rayon::vec, rayon::slice and rayon::iter::map.
struct LongCallback(u64);
impl<T: Send> ProducerCallback<T> for LongCallback {
    type Output = u64;
    #[inline]
    fn callback<P: Producer<Item = T>>(self, p: P) -> u64 {
        black_box(p);
        weight::<4>(weight::<3>(weight::<2>(weight::<1>(self.0))))
    }
}
#[inline(never)]
pub fn long_vec(v: Vec<u64>, x: u64) -> u64 {
    v.into_par_iter().with_producer(LongCallback(x))
}
#[inline(never)]
pub fn long_slice(v: &[u64], x: u64) -> u64 {
    v.par_iter().with_producer(LongCallback(x))
}
pub struct Longer(u64);
impl ParallelIterator for Longer {
    type Item = u64;
    #[inline]
    fn drive_unindexed<C: UnindexedConsumer<u64>>(self, c: C) -> C::Result {
        black_box(weight::<4>(weight::<3>(weight::<2>(weight::<1>(self.0)))));
        c.into_folder().consume(self.0).complete()
    }
}
#[inline(never)]
pub fn long_map(x: u64) {
    Longer(x).map(|x| x ^ 1).for_each(|x| {
        black_box(x);
    })
}
/// Filler for rayon::iter::try_reduce.
#[inline(never)]
pub fn long_try(x: u64) -> Option<u64> {
    Long(Some(x), x).try_reduce(|| 0, |a, b| a.checked_add(b))
}
macro_rules! many {
    ($($a:literal)*) => { many!(@ [] $([$a 0] [$a 1] [$a 2] [$a 3] [$a 4] [$a 5] [$a 6] [$a 7] [$a 8] [$a 9])*); };
    (@ [$($t:tt)*] $([$a:literal $b:literal])*) => { many!(# $([$a $b 0] [$a $b 1] [$a $b 2] [$a $b 3] [$a $b 4] [$a $b 5] [$a $b 6] [$a $b 7] [$a $b 8] [$a $b 9])*); };
    (# $([$a:literal $b:literal $c:literal])*) => {
        /// Filler: every element type adds a drop function to alloc::raw_vec and to alloc::vec::into_iter.
        pub struct Many($(
            IntoIter<[u8; { $a * 100 + $b * 10 + $c }]>, IntoIter<[u16; { $a * 100 + $b * 10 + $c }]>,
            IntoIter<[u32; { $a * 100 + $b * 10 + $c }]>, IntoIter<[u64; { $a * 100 + $b * 10 + $c }]>,
        )*);
    };
}
many!(0 1 2 3 4 5 6 7 8);
pub struct Heavy(u64, Many);
impl Drop for Heavy {
    #[inline]
    fn drop(&mut self) {
        black_box(weight::<4>(weight::<3>(weight::<2>(weight::<1>(self.0)))));
    }
}
#[inline(never)]
pub fn drop_list(l: LinkedList<Heavy>) {
    drop(l)
}

/// A second owner of the error's drop glue among the jobs: with one owner only, LLVM inlines the glue too early.
#[inline(never)]
pub fn faults(x: &u64, y: &u64) -> (Option<Fault>, Option<Fault>) {
    rayon::join(|| first_fault(x), || first_fault(y))
}

fn main() {
    black_box(faults as fn(_, _) -> _);
    black_box(verify as fn(_, _, _, _) -> _);
    black_box(extra as fn(_, _) -> _);
    black_box(drop_list as fn(_));
    black_box(long_try as fn(_) -> _);
    black_box(long_root as fn(_) -> _);
    black_box(long_registry as fn(_) -> _);
    black_box(long_bridge as fn(_));
    black_box(long_vec as fn(_, _) -> _);
    black_box(long_slice as fn(_, _) -> _);
    black_box(long_map as fn(_));
}
