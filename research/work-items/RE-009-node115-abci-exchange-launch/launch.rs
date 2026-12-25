//! RE-009. Exchange root launchers. Only 'launch' gets text comparison credit.
//! The nested methods witness type tags and slot mutations in the probe.
use rayon::prelude::*;
use std::sync::atomic::{AtomicU64, Ordering};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Failure {
    Reserved0,
    NotChildren,
    Reserved2,
    Count,
}

pub enum Node {
    Children(Vec<Option<Node>>),
    Leaf(Box<Trace>),
}

pub struct Trace {
    tag: usize,
    address: usize,
    visits: usize,
    failure: Option<Failure>,
}

trait Visit: Sync {
    fn visit(&self, out: &mut Node) -> Result<(), Failure>;
    fn create(&self) -> Node;
}

#[repr(transparent)]
struct Entry<T, const TAG: usize>(T);
#[repr(transparent)]
struct Owned<T, const TAG: usize>(T);
type Tracked<T, const TAG: usize> = Entry<Owned<T, TAG>, TAG>;

// This harness only observes which type reached each virtual method. The
// operation on a real child remains a separate #115 reconstruction problem.
static DROPPED_TAGS: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
fn note_drop(tag: usize) {
    DROPPED_TAGS.fetch_or(1_u64 << tag, Ordering::Relaxed);
}

#[inline(never)]
fn note_create(tag: usize, address: usize) -> Node {
    Node::Leaf(Box::new(Trace {
        tag,
        address,
        visits: 0,
        failure: None,
    }))
}

#[inline(never)]
fn note_visit(tag: usize, address: usize, out: &mut Node) -> Result<(), Failure> {
    let Node::Leaf(trace) = out else {
        return Err(Failure::Reserved0);
    };
    if (trace.tag, trace.address) != (tag, address) {
        return Err(Failure::Reserved2);
    }
    trace.visits += 1;
    match trace.failure.take() {
        None => Ok(()),
        Some(failure) => Err(failure),
    }
}

impl<T, const TAG: usize> Drop for Owned<T, TAG> {
    fn drop(&mut self) {
        note_drop(TAG)
    }
}

impl<T: Sync, const TAG: usize> Visit for Entry<T, TAG> {
    fn visit(&self, out: &mut Node) -> Result<(), Failure> {
        note_visit(TAG, (&raw const *self).addr(), out)
    }
    fn create(&self) -> Node {
        note_create(TAG, (&raw const *self).addr())
    }
}

mod dispatch {
    use super::*;

    pub(super) fn group<const N: usize>(
        out: &mut Node,
        parts: [&[&dyn Visit]; N],
    ) -> Result<(), Failure> {
        let Node::Children(slots) = out else {
            return Err(Failure::NotChildren);
        };
        let slots: &mut [Option<Node>; N] = slots
            .as_mut_slice()
            .try_into()
            .map_err(|_| Failure::Count)?;
        slots
            .par_iter_mut()
            .zip(parts)
            .try_for_each(|(slot, part)| {
                part.iter()
                    .try_for_each(|item| item.visit(slot.get_or_insert_with(|| item.create())))
            })
    }
}

macro_rules! captures {
    ($($field:ident: $kind:ident<$storage:ty, $tag:literal>),* $(,)?) => {
        // Ordinal zero borrows the first sixteen pointers together.
        // The rest borrow individual entries from pointer indices 16..73.
        #[repr(C)]
        pub struct Captures<'a> {
            locus: Entry<[&'a u8; 16], 1>,
            $($field: &'a $kind<$storage, $tag>,)*
        }

        #[inline(never)]
        #[unsafe(no_mangle)]
        pub fn launch(c: &Captures, out: &mut Node) -> Result<(), Failure> {
            dispatch::group(out, [&[&c.locus], $(&[c.$field],)*])
        }

        #[cfg(test)]
        fn exercise() {
            $(let $field: $kind<$storage, $tag> = tests::Fixture::blank();)*
            let row = Captures {
                locus: Entry([&0; 16]),
                $($field: &$field,)*
            };
            let positions = [0, $(std::mem::offset_of!(Captures, $field),)*];
            let addresses = [(&raw const row).addr(), $((&raw const $field).addr(),)*];
            tests::check(&row, &positions, &addresses);
        }
    };
}

// Field labels follow the compact Exchange key/ordinal mapping. Storage
// arrays represent visible size/alignment only. Distinct tags retain even
// the two 8-byte tables whose #115 method targets coincide.
captures! {
    perp_dexs: Tracked<[u64; 3], 2>,
    spot_books: Tracked<[u64; 3], 3>,
    agent_tracker: Tracked<[u64; 45], 4>,
    funding_distribute_guard: Entry<[u64; 2], 5>,
    funding_update_guard: Entry<[u64; 2], 5>,
    sub_account_tracker: Tracked<[u64; 18], 6>,
    allowed_liquidators: Tracked<[u64; 3], 7>,
    bridge2: Tracked<[u64; 61], 8>,
    staking: Tracked<[u64; 16], 9>,
    c_staking: Tracked<[u64; 108], 10>,
    funding_err_dur_guard: Entry<[u64; 4], 11>,
    max_order_distance_from_anchor: Entry<u64, 12>,
    scheduled_freeze_height: Entry<[u64; 2], 13>,
    cancel_aggressive_orders_at_open_interest_cap_guard: Entry<[u64; 2], 5>,
    last_hlp_cancel_time: Entry<[u32; 3], 14>,
    post_only_until_time: Entry<[u32; 3], 14>,
    post_only_until_height: Entry<u64, 15>,
    spot_twap_tracker: Tracked<[u64; 11], 16>,
    user_to_display_name: Tracked<[u64; 4], 17>,
    book_empty_user_states_pruning_guard: Entry<[u64; 2], 5>,
    user_to_scheduled_cancel: Tracked<[u64; 4], 18>,
    hyperliquidity: Tracked<[u64; 6], 19>,
    spot_disabled: Entry<u8, 20>,
    prune_agent_idx: Entry<u64, 21>,
    max_hlp_withdraw_fraction_per_day: Entry<u64, 12>,
    hlp_start_of_day_account_value: Entry<[u64; 2], 22>,
    pvs: Entry<[u64; 2], 23>,
    register_token_gas_auction: Entry<[u64; 8], 24>,
    perp_deploy_gas_auction: Entry<[u64; 8], 24>,
    spot_pair_deploy_gas_auction: Entry<[u64; 8], 24>,
    hyper_evm: Tracked<[u64; 1243], 25>,
    vtg: Tracked<[u64; 7], 26>,
    begin_block_logic_guard: Entry<[u64; 2], 5>,
    user_to_evm_state: Tracked<[u64; 4], 27>,
    multi_sig_tracker: Tracked<[u64; 4], 28>,
    reserve_accumulators: Tracked<[u64; 4], 29>,
    partial_liquidation_cooldown: Entry<[u64; 2], 30>,
    evm_enabled: Entry<u8, 20>,
    validator_l1_vote_tracker: Tracked<[u64; 9], 31>,
    staking_link_tracker: Tracked<[u64; 4], 32>,
    action_delayer: Tracked<[u64; 15], 33>,
    default_hip3_limits: Entry<[u64; 6], 34>,
    hip3_stale_mark_px_guard: Entry<[u64; 2], 5>,
    disabled_precompiles: Tracked<[u64; 3], 35>,
    lvt: Entry<[u32; 3], 14>,
    hip3_no_cross: Entry<u8, 20>,
    initial_usdc_evm_system_balance: Entry<u64, 36>,
    validator_l1_stream_tracker: Tracked<[u64; 8], 37>,
    user_to_evm_to_l1_wei_remaining: Tracked<[u64; 4], 38>,
    dex_abstraction_enabled: Entry<u8, 20>,
    hil: Entry<[u64; 5], 39>,
    oh: Tracked<[u64; 4], 40>,
    pt: Tracked<[u64; 22], 41>,
    pmi: Entry<[u8; 21], 42>,
    pmn: Entry<u64, 21>,
    lhvt: Tracked<[u64; 23], 43>,
    advt: Tracked<[u64; 23], 44>,
    msc: Tracked<[u64; 31], 45>,
}

fn main() {
    std::hint::black_box(launch as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    pub trait Fixture {
        fn blank() -> Self;
    }

    impl Fixture for u8 {
        fn blank() -> Self {
            0
        }
    }

    impl Fixture for u64 {
        fn blank() -> Self {
            0
        }
    }

    impl<T: Default + Copy, const N: usize> Fixture for [T; N] {
        fn blank() -> Self {
            [T::default(); N]
        }
    }

    impl<T: Fixture, const K: usize> Fixture for Entry<T, K> {
        fn blank() -> Self {
            Self(T::blank())
        }
    }

    impl<T: Fixture, const K: usize> Fixture for Owned<T, K> {
        fn blank() -> Self {
            Self(T::blank())
        }
    }

    const TAGS: [usize; 59] = [
        1, 2, 3, 4, 5, 5, 6, 7, 8, 9, 10, 11, 12, 13, 5, 14, 14, 15, 16, 17, 5, 18, 19, 20, 21, 12,
        22, 23, 24, 24, 24, 25, 26, 5, 27, 28, 29, 30, 20, 31, 32, 33, 34, 5, 35, 14, 20, 36, 37,
        38, 20, 39, 40, 41, 42, 21, 43, 44, 45,
    ];

    fn slots(count: usize) -> Node {
        Node::Children((0..count).map(|_| None).collect())
    }

    fn verify_children(out: &Node, addresses: &[usize], visits: impl Fn(usize) -> usize) {
        let Node::Children(children) = out else {
            panic!()
        };
        assert_eq!(children.len(), 59);
        for (i, child) in children.iter().enumerate() {
            if visits(i) == 0 {
                assert!(child.is_none());
                continue;
            }
            let Some(Node::Leaf(trace)) = child else {
                panic!()
            };
            assert_eq!(
                (trace.tag, trace.address, trace.visits),
                (TAGS[i], addresses[i], visits(i))
            );
        }
    }

    pub fn check(row: &Captures, positions: &[usize; 59], addresses: &[usize; 59]) {
        assert_eq!(size_of::<Captures>(), 74 * 8);
        assert_eq!(size_of::<Option<Node>>(), 24);
        assert_eq!(positions[0], 0);
        for (i, p) in positions.iter().enumerate().skip(1) {
            assert_eq!(*p, 8 * (15 + i));
        }
        assert_eq!(
            launch(row, &mut note_create(0, 0)),
            Err(Failure::NotChildren)
        );
        for n in [0, 58, 60] {
            assert_eq!(launch(row, &mut slots(n)), Err(Failure::Count));
        }

        let parallel = rayon::ThreadPoolBuilder::new()
            .num_threads(3)
            .build()
            .unwrap();
        let mut out = slots(59);
        for times in 1..=2 {
            assert_eq!(parallel.install(|| launch(row, &mut out)), Ok(()));
            verify_children(&out, addresses, |_| times);
        }

        // Short-circuit order is deterministic only on the single worker.
        let serial = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        for i in 0..59 {
            let mut out = slots(59);
            let Node::Children(children) = &mut out else {
                panic!()
            };
            let mut existing = note_create(TAGS[i], addresses[i]);
            let Node::Leaf(trace) = &mut existing else {
                panic!()
            };
            let failure = match i % 4 {
                0 => Failure::Reserved0,
                1 => Failure::NotChildren,
                2 => Failure::Reserved2,
                _ => Failure::Count,
            };
            trace.failure = Some(failure);
            children[i] = Some(existing);
            let err = serial.install(|| launch(row, &mut out)).unwrap_err();
            assert_eq!(err as usize, i % 4);
            verify_children(&out, addresses, |n| usize::from(n <= i));
            assert_eq!(serial.install(|| launch(row, &mut out)), Ok(()));
            verify_children(&out, addresses, |n| 1 + usize::from(n <= i));
        }
    }

    #[test]
    fn layout_reuse_errors_and_order() {
        exercise();
        let drop_tags = [
            2, 3, 4, 6, 7, 8, 9, 10, 16, 17, 18, 19, 25, 26, 27, 28, 29, 31, 32, 33, 35, 37, 38,
            40, 41, 43, 44, 45,
        ];
        let mask = drop_tags.iter().fold(0_u64, |mask, tag| mask | (1 << tag));
        assert_eq!(DROPPED_TAGS.load(Ordering::Relaxed), mask);
    }
}
