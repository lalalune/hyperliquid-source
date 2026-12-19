//! Locus child 8 (`blp`) read from a compact Exchange image with borrowed
//! map buffers, tree nodes and table rows. Expected trees are built from
//! independently stated records, column by column, following packet
//! RE-009-i11359-compact-locus-blp. The field offset comes from the pinned
//! capture table; the tree node layouts are the iterator facts in that
//! packet (0x37ccd60, 0x37c8120, 0x37c9030), not the implementation.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{
    ReductionNode, ReductionRow, blake3_hash, signature_tracker::PackedDateTime,
};
use std::collections::BTreeMap;

const CAPTURES: &str = include_str!(
    "../../../research/work-items/RE-009-node115-locus-context-root-captures/captures.tsv"
);
const HEIGHT: u64 = 41;
const TREE: u64 = 1 << 63;

fn blp_offset() -> usize {
    let row = CAPTURES
        .lines()
        .find(|line| line.starts_with("0.8\t"))
        .unwrap();
    let cols: Vec<_> = row.split('\t').collect();
    assert_eq!(cols[1], "blp");
    assert_eq!(cols[3], "0x6479498");
    assert_eq!(cols[4], "0x37146b0");
    usize::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap()
}

type Allocations = BTreeMap<u64, Vec<u8>>;

fn report(image: &[u8], allocations: &Allocations) -> Node115RootReport {
    let borrowed: BTreeMap<u64, &[u8]> = allocations
        .iter()
        .map(|(k, v)| (*k, v.as_slice()))
        .collect();
    Node115RootReport::from_compact_exchange_with_allocations(image, HEIGHT, &borrowed).unwrap()
}

fn blp(image: &[u8], allocations: &Allocations) -> Option<ReductionNode> {
    report(image, allocations)
        .locus_children()
        .nth(8)
        .unwrap()
        .capture
        .cloned()
}

fn known(image: &[u8], allocations: &Allocations) -> Vec<usize> {
    report(image, allocations)
        .locus_children()
        .filter(|c| c.capture.is_some())
        .map(|c| c.index)
        .collect()
}

fn leaf(bytes: &[u8]) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(bytes))
}

fn unit() -> ReductionNode {
    leaf(&[])
}

fn words(values: impl IntoIterator<Item = u64>) -> ReductionNode {
    leaf(
        &values
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect::<Vec<_>>(),
    )
}

fn branch(rows: impl IntoIterator<Item = (u64, ReductionNode)>) -> ReductionNode {
    ReductionNode::Nested(
        rows.into_iter()
            .map(|(index, value)| ReductionRow { index, value })
            .collect(),
    )
}

/// A qword column and its zero-sized sibling.
fn with_unit(values: impl IntoIterator<Item = u64>) -> ReductionNode {
    branch([(0, words(values)), (1, unit())])
}

/// (date word, seconds, fraction).
type Clock = (i32, u32, u32);

fn clocks(values: impl IntoIterator<Item = Clock>) -> ReductionNode {
    leaf(
        &values
            .into_iter()
            .flat_map(|(date, secs, frac)| PackedDateTime { date, secs, frac }.leaf_bytes())
            .collect::<Vec<_>>(),
    )
}

fn put(b: &mut [u8], at: usize, w: u64) {
    b[at..at + 8].copy_from_slice(&w.to_le_bytes());
}

fn put_clock(b: &mut [u8], at: usize, c: Clock) {
    b[at..at + 4].copy_from_slice(&c.0.to_le_bytes());
    b[at + 4..at + 8].copy_from_slice(&c.1.to_le_bytes());
    b[at + 8..at + 12].copy_from_slice(&c.2.to_le_bytes());
}

/// Option nodes: [0] payload column (only once some record is Some),
/// [1] the tags.
fn option(tags: &[bool], payload: Option<ReductionNode>) -> ReductionNode {
    let mut rows = Vec::new();
    if let Some(p) = payload {
        rows.push((0, p));
    }
    rows.push((1, words(tags.iter().map(|t| u64::from(*t)))));
    branch(rows)
}

/// A nonzero-qword option whose payload is a qword with a unit sibling.
fn nonzero(values: &[u64]) -> ReductionNode {
    let somes: Vec<u64> = values.iter().copied().filter(|v| *v != 0).collect();
    let tags: Vec<bool> = values.iter().map(|v| *v != 0).collect();
    option(&tags, (!somes.is_empty()).then(|| with_unit(somes)))
}

/// Map node: keys and values only for a nonempty map; count always.
fn map(keys: Vec<u8>, values: Option<ReductionNode>, counts: ReductionNode) -> ReductionNode {
    let mut rows = Vec::new();
    if let Some(v) = values {
        rows.push((0, leaf(&keys)));
        rows.push((1, v));
    }
    rows.push((2, counts));
    branch(rows)
}

/// A ring-or-tree map field: in ring form [cap, buffer, head, len]; in tree
/// form [1 << 63, root, height 0, len] with one leaf node image.
#[derive(Clone, Copy)]
enum Form {
    Ring { cap: u64, head: u64 },
    Tree,
}

/// Node layout (parent, keys, values, value width, length, size) from the
/// iterator facts of the packet.
struct Node {
    keys: usize,
    key: usize,
    values: usize,
    width: usize,
    len: usize,
    size: usize,
}

const POOL_NODE: Node = Node {
    keys: 0x798,
    key: 8,
    values: 0,
    width: 176,
    len: 0x7f2,
    size: 0x7f8,
};
const USER_NODE: Node = Node {
    keys: 0x270,
    key: 20,
    values: 8,
    width: 56,
    len: 0x34e,
    size: 0x350,
};
const SLOT_NODE: Node = Node {
    keys: 0x168,
    key: 8,
    values: 0,
    width: 32,
    len: 0x1c2,
    size: 0x1c8,
};

/// Write a map of (key, value) records at `field`, allocating `id`.
fn put_map(
    field: &mut [u8],
    allocations: &mut Allocations,
    id: u64,
    form: Form,
    node: &Node,
    value_at: usize,
    entries: &[(Vec<u8>, Vec<u8>)],
) {
    let stride = value_at + node.width;
    let len = entries.len() as u64;
    if entries.is_empty() {
        put(field, 0, 0);
        put(field, 8, 0);
        put(field, 16, 0);
        put(field, 24, 0);
        return;
    }
    match form {
        Form::Ring { cap, head } => {
            let mut buf = vec![0x5a; cap as usize * stride];
            for (i, (k, v)) in entries.iter().enumerate() {
                let slot = (head as usize + i) % cap as usize;
                let row = &mut buf[slot * stride..(slot + 1) * stride];
                row[..k.len()].copy_from_slice(k);
                row[value_at..].copy_from_slice(v);
            }
            allocations.insert(id, buf);
            for (at, w) in [(0, cap), (8, id), (16, head), (24, len)] {
                put(field, at, w);
            }
        }
        Form::Tree => {
            let mut b = vec![0; node.size];
            b[node.len..node.len + 2].copy_from_slice(&(entries.len() as u16).to_le_bytes());
            for (i, (k, v)) in entries.iter().enumerate() {
                let ka = node.keys + i * node.key;
                b[ka..ka + node.key].copy_from_slice(k);
                let va = node.values + i * node.width;
                b[va..va + node.width].copy_from_slice(v);
            }
            allocations.insert(id, b);
            for (at, w) in [(0, TREE), (8, id), (16, 0), (24, len)] {
                put(field, at, w);
            }
        }
    }
}

/// The 176-byte value of the map at blp +0x58.
#[derive(Clone)]
struct Pool {
    key: u64,
    clock: Clock,
    /// +0x18, +0x20, +0x28.
    units: [u64; 3],
    /// +0x30, +0x38 (zero is None).
    nonzero: [u64; 2],
    /// Two 32-byte records at +0x40: three qwords with units, one qword.
    records: [[u64; 4]; 2],
    /// +0x80..+0xa0.
    quad: [u64; 4],
    /// +0x10.
    unit: u64,
    /// +0 tag, +8 payload.
    option: Option<u64>,
}

fn pool(k: u64) -> Pool {
    Pool {
        key: 1000 + k,
        clock: ((2024 << 13) | (40 << 4) | 1, 60 * k as u32, 5),
        units: [k + 1, k + 2, k + 3],
        nonzero: [if k % 2 == 0 { 0 } else { k + 4 }, k + 5],
        records: [
            [k + 6, k + 7, k + 8, k + 9],
            [k + 10, k + 11, k + 12, k + 13],
        ],
        quad: [k + 14, k + 15, k + 16, k + 17],
        unit: k + 18,
        option: (k % 3 != 0).then_some(k + 19),
    }
}

fn pool_bytes(p: &Pool) -> Vec<u8> {
    let mut v = vec![0x77; 176];
    put(&mut v, 0, u64::from(p.option.is_some()));
    put(&mut v, 8, p.option.unwrap_or(0xdead));
    put(&mut v, 0x10, p.unit);
    for (i, w) in p.units.iter().enumerate() {
        put(&mut v, 0x18 + 8 * i, *w);
    }
    put(&mut v, 0x30, p.nonzero[0]);
    put(&mut v, 0x38, p.nonzero[1]);
    for (r, rec) in p.records.iter().enumerate() {
        for (i, w) in rec.iter().enumerate() {
            put(&mut v, 0x40 + 0x20 * r + 8 * i, *w);
        }
    }
    for (i, w) in p.quad.iter().enumerate() {
        put(&mut v, 0x80 + 8 * i, *w);
    }
    put_clock(&mut v, 0xa0, p.clock);
    v
}

fn pool_values(ps: &[Pool]) -> ReductionNode {
    let col = |f: &dyn Fn(&Pool) -> u64| ps.iter().map(f).collect::<Vec<_>>();
    let rec = |i: usize| {
        ps.iter()
            .flat_map(move |p| p.records.iter().map(move |r| r[i]))
    };
    let somes: Vec<u64> = ps.iter().filter_map(|p| p.option).collect();
    let tags: Vec<bool> = ps.iter().map(|p| p.option.is_some()).collect();
    branch([
        (0, clocks(ps.iter().map(|p| p.clock))),
        (1, with_unit(col(&|p| p.units[0]))),
        (2, with_unit(col(&|p| p.units[1]))),
        (3, with_unit(col(&|p| p.units[2]))),
        (4, nonzero(&col(&|p| p.nonzero[0]))),
        (5, nonzero(&col(&|p| p.nonzero[1]))),
        (
            6,
            branch([
                (
                    0,
                    branch([
                        (0, with_unit(rec(0))),
                        (1, with_unit(rec(1))),
                        (2, with_unit(rec(2))),
                        (3, words(rec(3))),
                    ]),
                ),
                (1, words(ps.iter().map(|_| 2))),
            ]),
        ),
        (
            7,
            branch((0..4).map(|i| (i as u64, words(col(&|p| p.quad[i]))))),
        ),
        (8, with_unit(col(&|p| p.unit))),
        (9, option(&tags, (!somes.is_empty()).then(|| words(somes)))),
    ])
}

/// A row of the table at blp +0x10.
#[derive(Clone)]
struct Entry {
    key: u64,
    /// +0x10, +0x18 (zero is None).
    a: u64,
    b: u64,
    /// +0 tag, +8 payload.
    option: Option<u64>,
}

fn entry_row(e: &Entry) -> Vec<u8> {
    let mut r = vec![0x33; 0x30];
    put(&mut r, 0, u64::from(e.option.is_some()));
    put(&mut r, 8, e.option.unwrap_or(0xbeef));
    put(&mut r, 0x10, e.a);
    put(&mut r, 0x18, e.b);
    put(&mut r, 0x28, e.key);
    r
}

fn table(es: &[Entry], count: u64) -> ReductionNode {
    let somes: Vec<u64> = es.iter().filter_map(|e| e.option).collect();
    let tags: Vec<bool> = es.iter().map(|e| e.option.is_some()).collect();
    let values = (!es.is_empty()).then(|| {
        branch([
            (0, nonzero(&es.iter().map(|e| e.a).collect::<Vec<_>>())),
            (1, nonzero(&es.iter().map(|e| e.b).collect::<Vec<_>>())),
            (
                2,
                option(&tags, (!somes.is_empty()).then(|| with_unit(somes))),
            ),
        ])
    });
    map(
        es.iter().flat_map(|e| e.key.to_le_bytes()).collect(),
        values,
        words([count]),
    )
}

/// The 56-byte value of the Address map at blp +0x88.
#[derive(Clone)]
struct User {
    key: u8,
    word: u64,
    clock: Clock,
    form: Form,
    /// (key, two records of two qwords with units).
    slots: Vec<(u64, [[u64; 2]; 2])>,
}

fn slot_bytes(s: &[[u64; 2]; 2]) -> Vec<u8> {
    let mut v = vec![0; 32];
    for (r, rec) in s.iter().enumerate() {
        put(&mut v, 0x10 * r, rec[0]);
        put(&mut v, 0x10 * r + 8, rec[1]);
    }
    v
}

fn user_bytes(u: &User, allocations: &mut Allocations, id: u64) -> Vec<u8> {
    let mut v = vec![0x44; 56];
    let entries: Vec<_> = u
        .slots
        .iter()
        .map(|(k, s)| (k.to_le_bytes().to_vec(), slot_bytes(s)))
        .collect();
    put_map(
        &mut v[..32],
        allocations,
        id,
        u.form,
        &SLOT_NODE,
        8,
        &entries,
    );
    put(&mut v, 0x20, u.word);
    put_clock(&mut v, 0x28, u.clock);
    v
}

fn users(us: &[User]) -> ReductionNode {
    let slots: Vec<_> = us.iter().flat_map(|u| u.slots.iter()).collect();
    let column = |i: usize| {
        slots
            .iter()
            .flat_map(move |s| [s.1[0][i], s.1[1][i]])
            .collect::<Vec<u64>>()
    };
    let inner_values = (!slots.is_empty()).then(|| {
        branch([
            (
                0,
                branch([(0, with_unit(column(0))), (1, with_unit(column(1)))]),
            ),
            (1, words(slots.iter().map(|_| 2))),
        ])
    });
    let inner = map(
        slots.iter().flat_map(|s| s.0.to_le_bytes()).collect(),
        inner_values,
        words(us.iter().map(|u| u.slots.len() as u64)),
    );
    let values = (!us.is_empty()).then(|| {
        branch([
            (
                0,
                branch([
                    (0, words(us.iter().map(|u| u.word))),
                    (1, clocks(us.iter().map(|u| u.clock))),
                ]),
            ),
            (1, inner),
        ])
    });
    map(
        us.iter().flat_map(|u| [u.key; 20]).collect(),
        values,
        words([us.len() as u64]),
    )
}

/// Every stored scalar of blp.
#[derive(Clone)]
struct Scalars {
    bytes: [u8; 6],
    words: [u64; 5],
    units: [u64; 2],
    pairs: [[u64; 2]; 5],
    stamp: (u64, Clock),
    pool_byte: u8,
    pool_word: u64,
    ledger: Option<u64>,
}

fn scalars(k: u64) -> Scalars {
    Scalars {
        bytes: [1, 0, 1, 1, 0, 1].map(|b| b ^ (k as u8 & 1)),
        words: [k + 1, k + 2, k + 3, k + 4, k + 5],
        units: [k + 6, k + 7],
        pairs: [
            [k + 8, k + 9],
            [k + 10, k + 11],
            [k + 12, k + 13],
            [k + 14, k + 15],
            [k + 16, k + 17],
        ],
        stamp: (k + 18, ((2025 << 13) | (3 << 4), 99, 1)),
        pool_byte: 1,
        pool_word: k + 19,
        ledger: Some(0x4059_0000_0000_0000 + k),
    }
}

struct Fixture {
    scalars: Scalars,
    pools: Vec<Pool>,
    pool_form: Form,
    entries: Vec<Entry>,
    entry_count: u64,
    users: Vec<User>,
    user_form: Form,
}

const POOLS_ID: u64 = 0x1000;
const ROWS_ID: u64 = 0x2000;
const USERS_ID: u64 = 0x3000;
const SLOTS_ID: u64 = 0x4000;

fn build(f: &Fixture) -> (Vec<u8>, Allocations) {
    let mut image = vec![0; 0x42c8];
    image[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    let at = blp_offset();
    let mut allocations = Allocations::new();
    let b = &mut image[at..at + 0x150];
    b.fill(0x11);
    let s = &f.scalars;
    for (off, v) in [0x148, 0x149, 0x14a, 0x14b, 0x14c, 0x14d]
        .into_iter()
        .zip(s.bytes)
    {
        b[off] = v;
    }
    for (off, w) in [0x110, 0x118, 0x120, 0x130, 0x138].into_iter().zip(s.words) {
        put(b, off, w);
    }
    put(b, 0x128, s.units[0]);
    put(b, 0x140, s.units[1]);
    for (off, p) in [0xa8, 0xb8, 0xc8, 0xd8, 0xe8].into_iter().zip(s.pairs) {
        put(b, off, p[0]);
        put(b, off + 8, p[1]);
    }
    put(b, 0xf8, s.stamp.0);
    put_clock(b, 0x100, s.stamp.1);
    b[0x80] = s.pool_byte;
    put(b, 0x78, s.pool_word);
    let pools: Vec<_> = f
        .pools
        .iter()
        .map(|p| (p.key.to_le_bytes().to_vec(), pool_bytes(p)))
        .collect();
    put_map(
        &mut b[0x58..0x78],
        &mut allocations,
        POOLS_ID,
        f.pool_form,
        &POOL_NODE,
        8,
        &pools,
    );
    put(b, 0, u64::from(s.ledger.is_some()));
    put(b, 8, s.ledger.unwrap_or(0x1234));
    // Table: capacity +0x10, rows +0x18, length +0x20, count +0x40.
    let t = 0x10;
    put(b, t, f.entries.len() as u64 + 1);
    put(b, t + 8, if f.entries.is_empty() { 0 } else { ROWS_ID });
    put(b, t + 0x10, f.entries.len() as u64);
    put(b, t + 0x30, f.entry_count);
    if !f.entries.is_empty() {
        allocations.insert(ROWS_ID, f.entries.iter().flat_map(entry_row).collect());
    }
    let users: Vec<_> = f
        .users
        .iter()
        .enumerate()
        .map(|(i, u)| {
            (
                vec![u.key; 20],
                user_bytes(u, &mut allocations, SLOTS_ID + i as u64),
            )
        })
        .collect();
    put_map(
        &mut b[0x88..0xa8],
        &mut allocations,
        USERS_ID,
        f.user_form,
        &USER_NODE,
        0x18,
        &users,
    );
    (image, allocations)
}

fn expected(f: &Fixture) -> ReductionNode {
    let s = &f.scalars;
    let byte = |i: usize| leaf(&[s.bytes[i]]);
    let pair = |i: usize| branch([(0, words([s.pairs[i][1]])), (1, words([s.pairs[i][0]]))]);
    let pools = map(
        f.pools.iter().flat_map(|p| p.key.to_le_bytes()).collect(),
        (!f.pools.is_empty()).then(|| pool_values(&f.pools)),
        words([f.pools.len() as u64]),
    );
    branch([
        (0, byte(0)),
        (1, byte(1)),
        (2, byte(2)),
        (3, byte(3)),
        (4, words([s.words[0]])),
        (5, words([s.words[1]])),
        (6, byte(4)),
        (7, words([s.words[2]])),
        (8, with_unit([s.units[0]])),
        (
            9,
            branch([
                (0, leaf(&[s.pool_byte])),
                (1, words([s.pool_word])),
                (2, pools),
            ]),
        ),
        (10, words([s.words[3]])),
        (11, words([s.words[4]])),
        (
            12,
            branch([
                (
                    0,
                    option(&[s.ledger.is_some()], s.ledger.map(|v| words([v]))),
                ),
                (1, table(&f.entries, f.entry_count)),
            ]),
        ),
        (13, pair(0)),
        (14, pair(1)),
        (15, pair(2)),
        (
            16,
            branch([(0, words([s.stamp.0])), (1, clocks([s.stamp.1]))]),
        ),
        (17, pair(3)),
        (18, pair(4)),
        (19, byte(5)),
        (20, with_unit([s.units[1]])),
        (21, users(&f.users)),
    ])
}

fn empty() -> Fixture {
    Fixture {
        scalars: Scalars {
            bytes: [0; 6],
            words: [0; 5],
            units: [0; 2],
            pairs: [[0; 2]; 5],
            stamp: (0, (0, 0, 0)),
            pool_byte: 0,
            pool_word: 0,
            ledger: None,
        },
        pools: vec![],
        pool_form: Form::Ring { cap: 0, head: 0 },
        entries: vec![],
        entry_count: 0,
        users: vec![],
        user_form: Form::Ring { cap: 0, head: 0 },
    }
}

fn full(pool_form: Form, user_form: Form, slot_form: Form) -> Fixture {
    Fixture {
        scalars: scalars(100),
        pools: vec![pool(1), pool(2), pool(3)],
        pool_form,
        entries: vec![
            Entry {
                key: 9,
                a: 5,
                b: 0,
                option: Some(77),
            },
            Entry {
                key: 4,
                a: 0,
                b: 6,
                option: None,
            },
        ],
        entry_count: 9,
        users: vec![
            User {
                key: 0xaa,
                word: 31,
                clock: ((2025 << 13) | (7 << 4), 10, 0),
                form: slot_form,
                slots: vec![(8, [[1, 2], [3, 4]]), (2, [[5, 6], [7, 8]])],
            },
            User {
                key: 0x0b,
                word: 32,
                clock: ((2025 << 13) | (8 << 4), 11, 0),
                form: Form::Ring { cap: 0, head: 0 },
                slots: vec![],
            },
            User {
                key: 0x5c,
                word: 33,
                clock: ((2025 << 13) | (9 << 4), 12, 0),
                form: slot_form,
                slots: vec![(6, [[9, 10], [11, 12]])],
            },
        ],
        user_form,
    }
}

const WRAP: Form = Form::Ring { cap: 4, head: 3 };

#[test]
fn zero_image_reads_the_empty_pool() {
    let mut image = vec![0; 0x42c8];
    image[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    assert_eq!(blp(&image, &Allocations::new()), Some(expected(&empty())));
    assert!(known(&image, &Allocations::new()).contains(&8));
}

#[test]
fn populated_pool_streams_every_column_in_visit_order() {
    let f = full(WRAP, WRAP, WRAP);
    let (image, allocations) = build(&f);
    let got = blp(&image, &allocations).unwrap();
    assert_eq!(got, expected(&f));
    // Row order is the stream order.
    let mut g = full(WRAP, WRAP, WRAP);
    g.pools.reverse();
    g.entries.reverse();
    g.users.reverse();
    let (image, allocations) = build(&g);
    let other = blp(&image, &allocations).unwrap();
    assert_eq!(other, expected(&g));
    assert_ne!(other, got);
}

#[test]
fn tree_and_ring_forms_agree() {
    let (image, allocations) = build(&full(WRAP, WRAP, WRAP));
    let want = blp(&image, &allocations).unwrap();
    for (pool_form, user_form, slot_form) in [
        (Form::Tree, WRAP, WRAP),
        (WRAP, Form::Tree, WRAP),
        (WRAP, WRAP, Form::Tree),
        (Form::Tree, Form::Tree, Form::Tree),
        (
            Form::Ring { cap: 3, head: 0 },
            Form::Ring { cap: 5, head: 1 },
            Form::Ring { cap: 2, head: 0 },
        ),
    ] {
        let (image, allocations) = build(&full(pool_form, user_form, slot_form));
        assert_eq!(blp(&image, &allocations).as_ref(), Some(&want));
    }
}

#[test]
fn option_payloads_appear_only_once_some_record_has_one() {
    let mut f = full(WRAP, WRAP, WRAP);
    f.scalars.ledger = None;
    for e in &mut f.entries {
        e.option = None;
        e.a = 0;
    }
    for p in &mut f.pools {
        p.option = None;
    }
    let (image, allocations) = build(&f);
    let got = blp(&image, &allocations).unwrap();
    assert_eq!(got, expected(&f));
    let ReductionNode::Nested(top) = &got else {
        panic!()
    };
    let ReductionNode::Nested(ledger) = &top[12].value else {
        panic!()
    };
    let ReductionNode::Nested(tag_only) = &ledger[0].value else {
        panic!()
    };
    assert_eq!(tag_only.len(), 1);
    assert_eq!(tag_only[0].index, 1);
}

#[test]
fn unread_bytes_do_not_change_the_tree_and_read_bytes_do() {
    let f = full(WRAP, WRAP, WRAP);
    let (image, allocations) = build(&f);
    let want = blp(&image, &allocations).unwrap();
    let at = blp_offset();
    // Padding +0x14e, +0x14f; byte struct padding +0x81..+0x88; stamp
    // clock padding +0x10c; table capacity (+0x10) and table words +0x18,
    // +0x20, +0x28 (blp +0x28..+0x40); the high dword of the option tag.
    for off in [
        0x14e, 0x14f, 0x81, 0x87, 0x10c, 0x10f, 0x10, 0x28, 0x30, 0x38, 0x4, 0x7,
    ] {
        let mut changed = image.clone();
        changed[at + off] ^= 0xff;
        assert_eq!(
            blp(&changed, &allocations).as_ref(),
            Some(&want),
            "blp +{off:#x}"
        );
    }
    for off in [
        0x148, 0x14d, 0x110, 0x128, 0x140, 0xa8, 0xb0, 0xf8, 0x104, 0x80, 0x78, 0x8, 0x40,
    ] {
        let mut changed = image.clone();
        changed[at + off] ^= 0x01;
        assert_ne!(
            blp(&changed, &allocations).as_ref(),
            Some(&want),
            "blp +{off:#x}"
        );
    }
    // Pool value (ring slot 3 holds the first pool, value at +8): padding
    // +0xac..+0xb0 and the payload of a None option are unread.
    let first = 3 * 0xb8 + 8;
    for off in [0xac, 0xaf] {
        let mut changed = allocations.clone();
        changed.get_mut(&POOLS_ID).unwrap()[first + off] ^= 0xff;
        assert_eq!(
            blp(&image, &changed).as_ref(),
            Some(&want),
            "pool +{off:#x}"
        );
    }
    for off in [0, 0x10, 0x18, 0x30, 0x40, 0x58, 0x80, 0x98, 0xa4] {
        let mut changed = allocations.clone();
        changed.get_mut(&POOLS_ID).unwrap()[first + off] ^= 0x01;
        assert_ne!(
            blp(&image, &changed).as_ref(),
            Some(&want),
            "pool +{off:#x}"
        );
    }
    // Table rows: +0x20 is unread; key, options and payload are read.
    let mut changed = allocations.clone();
    changed.get_mut(&ROWS_ID).unwrap()[0x20] ^= 0xff;
    assert_eq!(blp(&image, &changed).as_ref(), Some(&want), "row +0x20");
    for off in [0, 8, 0x10, 0x18, 0x28] {
        let mut changed = allocations.clone();
        changed.get_mut(&ROWS_ID).unwrap()[off] ^= 0x01;
        assert_ne!(blp(&image, &changed).as_ref(), Some(&want), "row +{off:#x}");
    }
    // Address rows: padding +20..+24 and value +0x34..+0x38 are unread.
    let user = 3 * 0x50;
    for off in [20, 23, 0x18 + 0x34, 0x18 + 0x37] {
        let mut changed = allocations.clone();
        changed.get_mut(&USERS_ID).unwrap()[user + off] ^= 0xff;
        assert_eq!(
            blp(&image, &changed).as_ref(),
            Some(&want),
            "user +{off:#x}"
        );
    }
}

#[test]
fn inconsistent_records_leave_only_blp_unknown() {
    let f = full(WRAP, WRAP, WRAP);
    let (image, allocations) = build(&f);
    let base = known(&image, &allocations);
    assert!(base.contains(&8));
    let at = blp_offset();
    let image_with = |off: usize, w: u64| {
        let mut i = image.clone();
        put(&mut i[at..], off, w);
        (i, allocations.clone())
    };
    let alloc_with = |id: u64, off: usize, b: u8| {
        let mut a = allocations.clone();
        a.get_mut(&id).unwrap()[off] = b;
        (image.clone(), a)
    };
    let without = |id: u64| {
        let mut a = allocations.clone();
        a.remove(&id);
        (image.clone(), a)
    };
    let mut duplicate_table = allocations.clone();
    duplicate_table.get_mut(&ROWS_ID).unwrap()[0x30 + 0x28..0x30 + 0x30]
        .copy_from_slice(&9u64.to_le_bytes());
    let mut duplicate_user = allocations.clone();
    duplicate_user.get_mut(&USERS_ID).unwrap()[0..20].fill(0xaa);
    let cases = [
        ("ledger tag 2", image_with(0, 2)),
        ("table rows null", image_with(0x18, 0)),
        ("table length past buffer", image_with(0x20, 3)),
        ("missing table rows", without(ROWS_ID)),
        ("duplicate table key", (image.clone(), duplicate_table)),
        ("table option tag 2", alloc_with(ROWS_ID, 0, 2)),
        ("missing pool ring", without(POOLS_ID)),
        ("pool option tag 2", alloc_with(POOLS_ID, 3 * 0xb8 + 8, 2)),
        ("missing user ring", without(USERS_ID)),
        ("duplicate user key", (image.clone(), duplicate_user)),
        ("missing slot ring", without(SLOTS_ID)),
        ("pool length past capacity", image_with(0x58 + 24, 5)),
    ];
    for (what, (image, allocations)) in cases {
        let now = known(&image, &allocations);
        let want: Vec<_> = base.iter().copied().filter(|i| *i != 8).collect();
        assert_eq!(now, want, "{what}");
        assert!(
            report(&image, &allocations)
                .to_string()
                .contains("[0.8] blp"),
            "{what}"
        );
    }
}
