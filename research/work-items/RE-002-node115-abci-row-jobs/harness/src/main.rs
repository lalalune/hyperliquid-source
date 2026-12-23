//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use d1_base::weight;
use rayon::iter::plumbing::{bridge_producer_consumer, Producer, ProducerCallback, UnindexedConsumer};
use rayon::prelude::*;
use std::hint::black_box;
use std::mem::MaybeUninit;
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
    find<'a>(t: &'a Table, k: &User) -> Option<&'a Value>;
    user_data(k: &User, s: &State, p: Param, v: Option<&Value>) -> Data;
    check_first(ctx: &u64, a: &Action) -> Option<Status>;
    check_second(ctx: &u64, a: &Action) -> Option<Status>;
}

pub type User = [u8; 20];
/// The 120-byte record of a user.
#[repr(C)]
pub struct Value([u64; 15]);
#[repr(C)]
pub struct Table([u64; 9]);
#[repr(C)]
pub struct Detail([u64; 4], Vec<u8>, [u64; 11]);
#[repr(C)]
pub struct Data(Vec<Detail>, [u64; 11]);
#[repr(C)]
pub struct Row(User, Data);
const _: () = assert!(size_of::<Row>() == 136 && size_of::<Detail>() == 144);
#[repr(C)]
pub struct State {
    prefix: [u64; 12],
    entries: Table,
}
#[repr(C, align(8))]
pub struct Param {
    kind: MaybeUninit<u32>,
    data: [u32; 3],
}
impl Param {
    fn owned(mut self) -> Self {
        self.kind.write(1);
        self
    }
}
static DEFAULT: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| Value([0; 15]));

/// A vector whose driver starts inside a job: rayon_core::job then imports the driver and with it the attributes that LLVM inferred
/// for the parameters of the recursive helper.
pub struct Queued<T>(pub Vec<T>);
struct Start<C> {
    len: usize,
    consumer: C,
}
impl<T, C: UnindexedConsumer<T>> ProducerCallback<T> for Start<C> {
    type Output = C::Result;
    fn callback<P: Producer<Item = T>>(self, p: P) -> C::Result {
        rayon::join(|| (), move || bridge_producer_consumer(self.len, p, self.consumer)).1
    }
}
impl<T: Send> ParallelIterator for Queued<T> {
    type Item = T;
    fn drive_unindexed<C: UnindexedConsumer<T>>(self, consumer: C) -> C::Result {
        let len = self.0.len();
        self.0.into_par_iter().with_producer(Start { len, consumer })
    }
    fn opt_len(&self) -> Option<usize> {
        Some(self.0.len())
    }
}

/// One row per user, made from the record of the user or from the default record.
#[inline(never)]
pub fn rows<const K: usize>(users: Vec<User>, ctx: &[u32; 3], state: &State) -> Vec<Row> {
    Queued(users)
        .map(move |a| {
            let p = Param { kind: MaybeUninit::uninit(), data: *ctx };
            let value = {
                let key = a;
                find(&state.entries, &key).unwrap_or(&DEFAULT)
            };
            let data = {
                let key = a;
                user_data(&key, state, p.owned(), Some(value))
            };
            Row(a, data)
        })
        .collect()
}

/// 112 bytes, 16-byte aligned: two owned variants, spare tags 0x1a2 (no error) and 0x1a3 (end of iteration).
#[repr(u16, align(16))]
pub enum Status {
    Message { inline_key: [u8; 20], descriptor: [u8; 20], digest: [u8; 32], detail: Vec<u8> } = 0,
    Nested { detail: Vec<Status> } = 0x1a1,
}
pub type Action = [u64; 45];
#[repr(C)]
pub struct Indexed {
    index: usize,
    error: Option<Status>,
}
#[repr(C)]
pub struct Checked<'a> {
    action: &'a Action,
    status: Indexed,
}
const _: () = assert!(size_of::<Option<Status>>() == 112 && size_of::<Checked>() == 144 && std::mem::offset_of!(Checked, status) == 16);
type Group<'a> = (&'a Vec<Action>, Vec<Option<Status>>);
type Prepared<'a> = (&'a Vec<Action>, Vec<Checked<'a>>);

macro_rules! groups {
    ($name:ident, $check:ident) => {
        /// Every group keeps its actions and gets one row per action: the earlier error, or the result of a check.
        #[inline(never)]
        pub fn $name<'a>(ctx: &u64, groups: Vec<Group<'a>>) -> Vec<Prepared<'a>> {
            Queued(groups)
                .map(|(actions, rows)| {
                    assert_eq!(actions.len(), rows.len());
                    let out = actions
                        .par_iter()
                        .zip(rows)
                        .enumerate()
                        .map(|(index, (action, prior))| Checked { action, status: Indexed { index, error: prior.or_else(|| $check(ctx, action)) } })
                        .collect();
                    (actions, out)
                })
                .collect()
        }
    };
}
groups!(groups_first, check_first);
groups!(groups_second, check_second);

/// Filler: rustc merges the smallest codegen units, so rayon_core::job and rayon_core::registry, which both hold copies of the join
/// closures with this long body, keep their own units.
#[inline(never)]
fn long_join(a: u64, b: u64) -> (u64, u64) {
    rayon::join(move || weight::<1>(a), move || weight::<2>(b))
}

fn main() {
    black_box(rows::<0> as fn(_, _, _) -> _);
    black_box(rows::<1> as fn(_, _, _) -> _);
    black_box(rows::<2> as fn(_, _, _) -> _);
    black_box(groups_first as fn(_, _) -> _);
    black_box(groups_second as fn(_, _) -> _);
    black_box(long_join as fn(_, _) -> _);
}
