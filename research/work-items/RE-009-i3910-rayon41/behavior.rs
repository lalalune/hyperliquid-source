// Only this separately authored executable runs. Cargo uses the unmodified locked crates.
#![forbid(unsafe_code)]

use rayon::iter::plumbing::{bridge_producer_consumer, Consumer, Producer, ProducerCallback};
use rayon::prelude::*;
use std::hint::black_box;
use std::io::{sink, Sink};
use std::sync::{atomic::{AtomicUsize, Ordering::SeqCst}, Mutex};

mod root;
pub mod root_dispatch;
pub mod snapshot_root;
use root_dispatch::{RootInput, VisitError};
use snapshot_root::SnapshotRoot;

const N: usize = 59;
type Node = SnapshotRoot<Sink>;
type Group<'a> = &'a [&'a dyn RootInput<Sink>];

struct Input {
    shape: Option<usize>,
    creates: AtomicUsize,
    visits: AtomicUsize,
    result: Result<(), VisitError>,
}

impl RootInput<Sink> for Input {
    fn create(&self) -> Node {
        assert_eq!(self.creates.fetch_add(1, SeqCst), 0);
        assert_eq!(self.visits.load(SeqCst), 0);
        if let Some(n) = self.shape {
            Node::Children((0..n).map(|_| None).collect())
        } else {
            Node::buffered_leaf(sink())
        }
    }
    fn visit(&self, node: &mut Node) -> Result<(), VisitError> {
        assert_eq!(self.creates.load(SeqCst), 1);
        self.visits.fetch_add(1, SeqCst);
        match (node, self.shape) {
            (Node::Children(children), Some(n)) => {
                assert_eq!(children.len(), n);
                assert!(children.iter().all(Option::is_none));
            }
            (Node::Leaf(w), None) => assert_eq!(w.capacity(), 32768),
            _ => panic!("receiver crosswired"),
        }
        self.result
    }
}

fn launch(inputs: &[Input; N], double: bool, width: usize) {
    let items: [[&dyn RootInput<Sink>; 1]; N] = std::array::from_fn(|i| [&inputs[i] as &dyn RootInput<Sink>]);
    let groups: [Group<'_>; N] = std::array::from_fn(|i| &items[i][..]);
    let mut node = Node::children::<N>();
    for pass in 1..=if double { 2 } else { 1 } {
        let outcome = root::launch(&mut node, groups);
        let mut first = Ok(());
        let mut pruned = false;
        for (i, child) in node.root_slots().unwrap().iter().enumerate() {
            let item = &inputs[i];
            assert_eq!(item.creates.load(SeqCst), usize::from(child.is_some()));
            assert_eq!(item.visits.load(SeqCst), if child.is_some() { pass } else { 0 });
            if child.is_some() {
                if width == 1 {
                    assert!(!pruned);
                    assert!(first.is_ok());
                }
                first = first.and(item.result);
            } else {
                pruned = true;
            }
        }
        assert_eq!(outcome, first);
        assert_eq!(outcome.is_ok(), inputs.iter().all(|r| r.result.is_ok()));
        if outcome.is_ok() {
            assert!(!pruned);
        }
    }
}

// Separate instrumentation, without modifying the production launch or
// Rayon. Record only final consumer intervals on a no-error indexed zip.
type Log = Mutex<Vec<(usize, usize)>>;
struct Trace<'a, P>(P, usize, usize, &'a Log);

impl<P: Producer> Producer for Trace<'_, P> {
    type Item = P::Item;
    type IntoIter = P::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        self.3.lock().unwrap().push((self.1, self.2));
        self.0.into_iter()
    }
    fn min_len(&self) -> usize { self.0.min_len() }
    fn max_len(&self) -> usize { self.0.max_len() }
    fn split_at(self, i: usize) -> (Self, Self) {
        let Self(inner, lo, hi, log) = self;
        assert_eq!(i, (hi - lo) / 2);
        let (a, b) = inner.split_at(i);
        (Self(a, lo, lo + i, log), Self(b, lo + i, hi, log))
    }
}

struct Drive<'a, C>(&'a Log, C);
impl<T: Send, C: Consumer<T>> ProducerCallback<T> for Drive<'_, C> {
    type Output = C::Result;
    fn callback<P: Producer<Item=T>>(self, p: P) -> Self::Output {
        bridge_producer_consumer(N, Trace(p, 0, N, self.0), self.1)
    }
}

struct Audit<'a, I>(&'a Log, I);
impl<I: IndexedParallelIterator> ParallelIterator for Audit<'_, I> {
    type Item = I::Item;
    fn drive_unindexed<C: rayon::iter::plumbing::UnindexedConsumer<Self::Item>>(
        self, consumer: C,
    ) -> C::Result {
        assert_eq!(self.1.len(), N);
        self.1.with_producer(Drive(self.0, consumer))
    }
}

fn run(w: usize, local: bool) {
    assert_eq!(rayon::current_thread_index().is_some(), local);
    assert_eq!(rayon::current_num_threads(), w);
    let mode = if local { "local" } else { "injected" };
    let shape: Vec<Option<usize>> = include_str!("slots.tsv").lines().skip(1)
        .map(|r| r.split('\t').nth(8).unwrap())
        .map(|x| if x == "leaf" { None } else { Some(x.parse().unwrap()) }).collect();
    assert_eq!(shape.len(), N);
    let make = |j: usize, e: VisitError, pair: bool| std::array::from_fn(|i| Input {
        shape: shape[i], creates: AtomicUsize::new(0), visits: AtomicUsize::new(0),
        result: if i == j { Err(e) } else if pair && i == N-1 { Err(VisitError::Count) }
                else { Ok(()) },
    });
    launch(&make(N, VisitError::Count, false), true, w);
    for j in 0..N {
        for e in [VisitError::Unknown0, VisitError::Leaf, VisitError::Unknown2, VisitError::Count] {
            launch(&make(j, e, false), false, w);
        }
    }
    for j in 0..N-1 {
        launch(&make(j, VisitError::Unknown2, true), false, w);
    }
    let mut dst = [usize::MAX; N];
    let src = std::array::from_fn::<_, N, _>(|i| i);
    let seen = Mutex::new(Vec::new());
    Audit(&seen, dst.par_iter_mut().zip(src.into_par_iter())).try_for_each(|(d, i)| {
        *d = i;
        Ok::<(), VisitError>(())
    }).unwrap();
    assert_eq!(dst, src);
    let mut calls = seen.into_inner().unwrap();
    calls.sort_unstable();
    print!("{mode} {w} successes 2 single_failures 236 paired_failures 58 intervals");
    for (a,b) in calls { print!(" {a}-{b}"); }
    println!();
}

fn main() {
    let width: usize = std::env::args().nth(1).unwrap().parse().unwrap();
    rayon::ThreadPoolBuilder::new().num_threads(width).build_global().unwrap();
    root::keep();
    run(width, false);
    rayon::join(|| run(width, true), || {});
}
