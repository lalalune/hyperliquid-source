// Included after RE-002's group harness. Stand-ins name visitor roles, not Rust type identities.
use std::num::{NonZeroU32, NonZeroU64};

#[repr(transparent)]
pub struct Wei(u64);
#[repr(transparent)]
pub struct Duration(f64);
#[repr(C)]
pub struct Time([u32; 2], NonZeroU32);

type Count = Leaf<usize, 1>;
type Rate = Leaf<f64, 2>;
type Delay = Leaf<Duration, 3>;
type Amount = Leaf<Wei, 4>;
type MaybeAmount = Leaf<Option<Wei>, 5>;
type Asset = Leaf<usize, 6>;
type Flag = Leaf<bool, 7>;
type Clock = Leaf<Time, 8>;
type MaybeClock = Leaf<Option<Time>, 9>;
type MaybeDelay = Leaf<Option<Duration>, 10>;
type Queue = Leaf<[u64;4], 11>;
type Counts = Leaf<[u64;4], 12>;
type Clocks = Leaf<[u64;4], 13>;
type Guard = Leaf<[u64;2], 14>;
type Ratio = Leaf<NonZeroU64, 15>;
type Word = Leaf<u64, 20>;

// Disjoint anchors. Different offsets and visit orders test type sharing.
row!(ema, 48, align(8), {
    num: Rate, denom: Rate, decay: Delay, samples: Count, last: MaybeClock
}, num denom decay last samples);
row!(evm, 32, align(8), { gas: Word, transactions: Count, time: Clock, flag: Flag },
    gas transactions flag time);
row!(identifier, 16, align(8), { height: Word, index: Count }, height index);
row!(meta, 96, align(8), {
    universe: Leaf<[u64;3],21>, name: Leaf<[u64;3],22>,
    tables: Leaf<[u64;4],23>, pdi: Leaf<u64,24>, collateral: Asset
}, universe pdi tables collateral name);
row!(locus, 64, align(8), {
    users: Counts, wait: Delay, max: Count, current: Count, a: Flag, b: Flag, c: Flag
}, wait a b max current users c);
row!(misc, 248, align(8), {
    delay: MaybeDelay, vectors: Leaf<[u64;10],25>, users: Leaf<[u64;4],26>,
    list: Leaf<[u64;4],27>, optional: Leaf<[u64;2],28>, guard: Guard, ratio: Ratio,
    count: Count, set: Leaf<[u64;3],29>, time: Clock, a: Flag, b: Flag
}, users vectors delay guard a b optional count time set list ratio);
row!(staking, 864, align(8), {
    history: Leaf<[u64;17],30>, optional: MaybeAmount, tracker: Leaf<[u64;7],31>,
    entries: Leaf<[u64;4],32>, pair: Leaf<[u64;8],33>, hashes: Leaf<[u64;4],34>,
    sets: Leaf<[u64;11],35>, first: Leaf<[u64;4],36>, second: Leaf<[u64;4],36>,
    values: Leaf<[u64;4],37>, sums: Leaf<[u64;4],38>, moments: Leaf<[u64;4],39>,
    nested: Leaf<[u64;8],40>, flags: Leaf<[u64;4],41>, p: Guard, q: Guard, r: Guard,
    one: Leaf<[u64;3],42>, two: Leaf<[u64;3],42>, amount: Amount,
    three: Leaf<[u64;3],42>, four: Leaf<[u64;3],43>,
    d: Delay, e: Delay, time: Clock, b: Flag
}, history one b two entries pair hashes p sets tracker first second values optional q sums r moments nested amount three four flags time d e);

// Held visitors. Explicit layout matches the independent serializer offsets.
row!(auction, 64, align(8), {
    end: MaybeAmount, guard: Guard, ratio: Ratio, start: Amount, token: Asset, minimum: Amount
}, guard start end token ratio minimum);
row!(delayer, 120, align(8), {
    queued: Queue, users: Counts, last: Clocks, total: Count, max: Count, scale: Rate
}, queued users last total max scale);
row!(priority, 176, align(8), {
    prp: Leaf<[u64;8],19>, pgp: Leaf<[u64;9],18>, gpa: Leaf<[u64;3],16>, gpc: Leaf<u64,17>, mdb: Amount
}, gpa gpc pgp prp mdb);
row!(cancel, 24, align(8), { n: Count, t: MaybeClock }, t n);
row!(rates, 64, align(8), {
    bucket: MaybeDelay, alternate: MaybeDelay, low: Delay, high: Delay, rate: Rate, active: Flag
}, low high rate bucket active alternate);
