//! l1/src/abci/hash_signature_tracker.rs: 0x5afa7f0 and 0x5afadd0.
use hl_rv_tracker_ext::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::marker::PhantomData;
use std::panic::Location;
use std::sync::LazyLock;

pub trait Kind {
    const ALERT: u8;
}
pub struct First;
pub struct Second;
impl Kind for First {
    const ALERT: u8 = 10;
}
impl Kind for Second {
    const ALERT: u8 = 11;
}

#[derive(Clone)]
pub struct Row(pub [u64; 9]);

pub enum Map<V> {
    Deque(VecDeque<V>),
    Tree(BTreeMap<u64, V>),
}

pub struct Quorum {
    pub rows: Map<[u64; 13]>,
    pub rest: [u64; 4],
    pub hash: Hash,
}

#[repr(C)]
pub struct Item<'a> {
    pub row: &'a Row,
    pub height: u64,
    pub hash: Hash,
    pub signed: Signed,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Stamp(pub [u32; 3]);

#[repr(C)]
pub struct Now {
    pub head: [u64; 2],
    pub height: u64,
    pub middle: [u64; 9],
    pub time: Stamp,
}

#[repr(C)]
pub struct Tracker<K> {
    pub votes: [u64; 12],
    pub done: Map<Stamp>,
    pub max: u64,
    pub other: u64,
    pub started: bool,
    pub pending: Option<Hash>,
    pub kind: PhantomData<K>,
}

static FLAG: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([1, 2, 3]));

type Pair = (Option<Hash>, Option<Address>);

impl<K: Kind> Tracker<K> {
    /// Adds one signed hash. True when it completed a quorum.
    #[inline(never)]
    pub fn add(
        &mut self,
        item: Item,
        kind: u8,
        context: &Context,
        state: &State,
        now: &Now,
    ) -> Result<bool, Error> {
        let height = item.height;
        let hash = item.hash;
        let row = item.row;
        let signed = &item.signed;
        let known = is_known(state, kind, signed);
        if !self.started && (known & (height == now.height)) {
            self.pending = Some(hash.clone());
        }
        let signers = state.signers();
        let who = signer(state, signed).filter(|a| signers.has(a));
        let key = recover(context, signed, context.chain).ok();
        if let (None, None) = (&key, &who) {
            return if known { Ok(false) } else { Err(Error::V149) };
        }
        if let Some(_hashes) = self.conflicts(height, hash.clone()) {
            alert(K::ALERT);
        }
        let mut complete = false;
        if let Some(quorum) =
            self.vote(height, hash.clone(), (key, who), row.clone(), context, &signers)
        {
            complete = true;
            if quorum.hash != hash {
                alert(K::ALERT);
            }
            self.max = self.max.max(height);
            LazyLock::force(&FLAG);
            insert(&mut self.done, height, &now.time);
            if height == now.height {
                self.started = true;
                self.pending = None;
            }
            self.prune(height.saturating_sub(50_000), &signers, None);
        }
        Ok(complete)
    }

    // Opaque stand-ins from here on. Their bodies are not compared.

    #[inline(never)]
    fn conflicts(&self, height: u64, hash: Hash) -> Option<Vec<Hash>> {
        may_unwind();
        black_box((self, height, &hash, K::ALERT));
        black_box(None)
    }

    #[inline(never)]
    fn vote(
        &mut self,
        height: u64,
        hash: Hash,
        who: Pair,
        row: Row,
        context: &Context,
        signers: &Signers,
    ) -> Option<Quorum> {
        may_unwind();
        black_box((self, height, &hash, &who, &row, context, signers, K::ALERT));
        black_box(None)
    }

    #[inline(never)]
    #[track_caller]
    fn prune(&mut self, below: u64, signers: &Signers, limit: Option<u64>) -> Vec<u64> {
        may_unwind();
        black_box((self, below, signers, limit, K::ALERT, Location::caller()));
        black_box(Vec::new())
    }

    /// A second caller with other arguments, so that no stand-in is specialised.
    #[inline(never)]
    pub fn other(&mut self, height: u64, time: &Stamp, state: &State) {
        let context = Context { head: [0; 11], chain: 0 };
        insert(&mut self.done, height, time);
        self.prune(height, &state.signers(), Some(height));
        self.vote(height, Hash([0; 32]), (None, None), Row([0; 9]), black_box(&context), &state.signers());
        self.conflicts(height, Hash([1; 32]));
    }
}

#[inline(never)]
#[track_caller]
fn insert(map: &mut Map<Stamp>, height: u64, time: &Stamp) -> Option<Stamp> {
    may_unwind();
    black_box((map, height, time, Location::caller()));
    black_box(None)
}

type Add<K> = fn(&mut Tracker<K>, Item, u8, &Context, &State, &Now) -> Result<bool, Error>;
type Other<K> = fn(&mut Tracker<K>, u64, &Stamp, &State);

#[inline(never)]
pub fn table() -> (Add<First>, Add<Second>, Other<First>, Other<Second>) {
    (Tracker::add, Tracker::add, Tracker::other, Tracker::other)
}
