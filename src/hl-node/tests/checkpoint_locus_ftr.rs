//! Locus child 3 (`ftr`) read from a compact Exchange image with borrowed
//! vector buffers, map buffers, tree nodes, strings, table rows and Address
//! set nodes. Expected trees are built from independently stated records,
//! column by column, following packet RE-009-i11359-compact-locus-ftr. The
//! field offset comes from the pinned capture table; the tree node layouts
//! are the iterator facts in that packet, not the implementation; the date
//! leaves are the values the packet's verifier obtains by executing the
//! #115 writer 0x141bdb0.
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

/// (packed chrono date, day number written by 0x141bdb0), executed by the
/// packet verifier.
const DATES: [(u32, i32); 6] = [
    (0xfd0645, 738985),
    (0xf64013, 719163),
    (0xfd36d2, 739616),
    (0xffffa117, -1444),
    (0x2010, 1),
    (0xffffffff, -220),
];

fn ftr_offset() -> usize {
    let row = CAPTURES
        .lines()
        .find(|line| line.starts_with("0.3\t"))
        .unwrap();
    let cols: Vec<_> = row.split('\t').collect();
    assert_eq!(cols[1], "ftr");
    assert_eq!(cols[3], "0x64793f8");
    assert_eq!(cols[4], "0x3d24e80");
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

fn ftr(image: &[u8], allocations: &Allocations) -> Option<ReductionNode> {
    report(image, allocations)
        .locus_children()
        .nth(3)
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
    branch([(0, words(values)), (1, leaf(&[]))])
}

/// Four binary64 columns.
fn quads<'a>(values: impl Iterator<Item = &'a [u64; 4]> + Clone) -> ReductionNode {
    branch((0..4).map(|i| (i as u64, words(values.clone().map(|q| q[i])))))
}

type Clock = (i32, u32, u32);

fn clocks(values: impl IntoIterator<Item = Clock>) -> ReductionNode {
    leaf(
        &values
            .into_iter()
            .flat_map(|(date, secs, frac)| PackedDateTime { date, secs, frac }.leaf_bytes())
            .collect::<Vec<_>>(),
    )
}

fn days(packed: impl IntoIterator<Item = u32>) -> ReductionNode {
    let day = |p| DATES.iter().find(|d| d.0 == p).unwrap().1;
    leaf(
        &packed
            .into_iter()
            .flat_map(|p| day(p).to_le_bytes())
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

/// Vector node: elements only once there is one; the length always.
fn vector(elements: Option<ReductionNode>, len: usize) -> ReductionNode {
    let mut rows = Vec::new();
    if let Some(e) = elements {
        rows.push((0, e));
    }
    rows.push((1, words([len as u64])));
    branch(rows)
}

#[derive(Clone, Copy, PartialEq)]
enum Form {
    Ring { cap: u64, head: u64 },
    Tree,
}

/// Ring stride and value offset; tree node slots from the iterator facts.
struct Node {
    stride: usize,
    value_at: usize,
    keys: usize,
    key: usize,
    values: usize,
    width: usize,
    len: usize,
    size: usize,
}

const PRICES: Node = Node { stride: 0x20, value_at: 0x18, keys: 0x60, key: 20, values: 8, width: 8, len: 0x13e, size: 0x140 };
const SHARES: Node = PRICES;
const EPOCHS: Node = Node { stride: 0x38, value_at: 8, keys: 0x218, key: 8, values: 0, width: 0x30, len: 0x272, size: 0x278 };
const NAMED: Node = Node { stride: 0x68, value_at: 0x18, keys: 0x378, key: 20, values: 0, width: 0x50, len: 0x456, size: 0x458 };
const STAMPS: Node = Node { stride: 0x20, value_at: 0x14, keys: 8, key: 20, values: 0xe4, width: 12, len: 0x16a, size: 0x170 };
const ALIASES: Node = Node { stride: 0x30, value_at: 0x18, keys: 8, key: 24, values: 0x110, width: 20, len: 0x1ee, size: 0x1f0 };
const OUTER: Node = Node { stride: 0x38, value_at: 0x18, keys: 0x168, key: 20, values: 0, width: 32, len: 0x246, size: 0x248 };
const INNER: Node = Node { stride: 0x10, value_at: 8, keys: 8, key: 8, values: 0x60, width: 8, len: 0xba, size: 0xc0 };

/// Write a map of (key, value) records at `field`, allocating `id`.
fn put_map(
    field: &mut [u8],
    allocations: &mut Allocations,
    id: u64,
    form: Form,
    node: &Node,
    entries: &[(Vec<u8>, Vec<u8>)],
) {
    let len = entries.len() as u64;
    if entries.is_empty() {
        field[..32].fill(0);
        return;
    }
    match form {
        Form::Ring { cap, head } => {
            let stride = node.stride;
            let mut buf = vec![0x5a; cap as usize * stride];
            for (i, (k, v)) in entries.iter().enumerate() {
                let slot = (head as usize + i) % cap as usize;
                let row = &mut buf[slot * stride..(slot + 1) * stride];
                row[..k.len()].copy_from_slice(k);
                row[node.value_at..node.value_at + v.len()].copy_from_slice(v);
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
                b[va..va + v.len()].copy_from_slice(v);
            }
            allocations.insert(id, b);
            for (at, w) in [(0, TREE), (8, id), (16, 0), (24, len)] {
                put(field, at, w);
            }
        }
    }
}

/// Write a vector (capacity, pointer, length) of `rows` at `field`.
fn put_vec(field: &mut [u8], allocations: &mut Allocations, id: u64, rows: Vec<Vec<u8>>) {
    put(field, 0, rows.len() as u64 + 2);
    put(field, 8, if rows.is_empty() { 0 } else { id });
    put(field, 0x10, rows.len() as u64);
    if !rows.is_empty() {
        allocations.insert(id, rows.concat());
    }
}

/// A String header for `s`, allocating its bytes at `id`.
fn put_string(allocations: &mut Allocations, id: u64, s: &str) -> Vec<u8> {
    let mut h = vec![0; 24];
    put(&mut h, 0, s.len() as u64 + 3);
    put(&mut h, 8, if s.is_empty() { 0 } else { id });
    put(&mut h, 0x10, s.len() as u64);
    if !s.is_empty() {
        allocations.insert(id, s.as_bytes().to_vec());
    }
    h
}

fn strings<'a>(values: impl IntoIterator<Item = &'a str>) -> ReductionNode {
    let mut out = Vec::new();
    for s in values {
        out.extend((s.len() as u64).to_le_bytes());
        out.extend(s.as_bytes());
    }
    leaf(&out)
}

/// A 48-byte vector element: four binary64 +0, unit qword +0x20, +0x28.
#[derive(Clone)]
struct Level {
    quad: [u64; 4],
    unit: u64,
    last: u64,
}

/// The 176-byte child 0.
#[derive(Clone)]
struct Book {
    quad: [u64; 4],
    levels: Vec<Level>,
    pairs: Vec<(u64, u64)>,
    words: [u64; 2],
    address: u8,
    prices: Vec<(u8, u64)>,
    price_form: Form,
    history: Vec<(u64, u64)>,
    byte: u8,
}

/// 0x4513cf0 payload: two quads and a date (zero is None).
#[derive(Clone)]
struct Band {
    low: [u64; 4],
    high: [u64; 4],
    date: u32,
}

/// 0x4514070 payload at record +8.
#[derive(Clone)]
struct Detail {
    quad: [u64; 4],
    f20: u64,
    band: Option<Band>,
    f70: u64,
}

/// One 0x100-byte table row.
#[derive(Clone)]
struct Row {
    key: u8,
    holder: Option<u8>,
    detail: Option<Detail>,
    shares: Vec<(u8, u64)>,
    share_form: Form,
    start: u32,
    epochs: Vec<(u64, [u64; 6])>,
    epoch_form: Form,
}

#[derive(Clone)]
struct Named {
    key: u8,
    name: &'static str,
    words: [u64; 3],
    stamps: Vec<(u8, Clock)>,
    stamp_form: Form,
}

#[derive(Clone)]
struct Fixture {
    book: Book,
    members: Vec<u8>,
    rows: Vec<Row>,
    row_count: u64,
    named: Vec<Named>,
    named_form: Form,
    aliases: Vec<(&'static str, u8)>,
    alias_form: Form,
    word: u64,
    units: [u64; 2],
    outer: Vec<(u8, Vec<(u64, u64)>, Form)>,
    outer_form: Form,
    byte: u8,
}

const SET_NODE: u64 = 0x500;

fn level_bytes(l: &Level) -> Vec<u8> {
    let mut v = vec![0x66; 0x30];
    for (i, w) in l.quad.iter().enumerate() {
        put(&mut v, 8 * i, *w);
    }
    put(&mut v, 0x20, l.unit);
    put(&mut v, 0x28, l.last);
    v
}

fn pair_bytes(p: &(u64, u64)) -> Vec<u8> {
    let mut v = vec![0; 16];
    put(&mut v, 0, p.0);
    put(&mut v, 8, p.1);
    v
}

fn row_bytes(r: &Row, allocations: &mut Allocations, id: u64) -> Vec<u8> {
    let mut v = vec![0x3c; 0x100];
    match &r.detail {
        None => put(&mut v, 0, 0),
        Some(d) => {
            put(&mut v, 0, 1);
            for (i, w) in d.quad.iter().enumerate() {
                put(&mut v, 8 + 8 * i, *w);
            }
            put(&mut v, 0x28, d.f20);
            match &d.band {
                None => v[0x70..0x74].fill(0),
                Some(b) => {
                    for i in 0..4 {
                        put(&mut v, 0x30 + 8 * i, b.low[i]);
                        put(&mut v, 0x50 + 8 * i, b.high[i]);
                    }
                    v[0x70..0x74].copy_from_slice(&b.date.to_le_bytes());
                }
            }
            put(&mut v, 0x78, d.f70);
        }
    }
    let shares: Vec<_> = r.shares.iter().map(|(k, w)| (vec![*k; 20], w.to_le_bytes().to_vec())).collect();
    put_map(&mut v[0x80..0xa0], allocations, id, r.share_form, &SHARES, &shares);
    let epochs: Vec<_> = r
        .epochs
        .iter()
        .map(|(k, e)| (k.to_le_bytes().to_vec(), e.iter().flat_map(|w| w.to_le_bytes()).collect()))
        .collect();
    put_map(&mut v[0xa0..0xc0], allocations, id + 1, r.epoch_form, &EPOCHS, &epochs);
    v[0xc0..0xc4].copy_from_slice(&r.start.to_le_bytes());
    v[0xc4] = u8::from(r.holder.is_some());
    v[0xc5..0xd9].fill(r.holder.unwrap_or(0xee));
    v[0xe8..0xfc].fill(r.key);
    v
}

fn named_bytes(n: &Named, allocations: &mut Allocations, id: u64) -> Vec<u8> {
    let mut v = vec![0x2d; 0x50];
    v[..24].copy_from_slice(&put_string(allocations, id, n.name));
    let stamps: Vec<_> = n
        .stamps
        .iter()
        .map(|(k, c)| {
            let mut b = vec![0; 12];
            put_clock(&mut b, 0, *c);
            (vec![*k; 20], b)
        })
        .collect();
    put_map(&mut v[0x18..0x38], allocations, id + 1, n.stamp_form, &STAMPS, &stamps);
    put(&mut v, 0x38, n.words[0]);
    put(&mut v, 0x40, n.words[1]);
    put(&mut v, 0x48, n.words[2]);
    v
}

fn build(f: &Fixture) -> (Vec<u8>, Allocations) {
    let mut image = vec![0; 0x42c8];
    image[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    let at = ftr_offset();
    let mut allocations = Allocations::new();
    let b = &mut image[at..at + 0x190];
    b.fill(0x11);
    let k = &f.book;
    put_vec(&mut b[0..0x18], &mut allocations, 0x100, k.levels.iter().map(level_bytes).collect());
    put_vec(&mut b[0x18..0x30], &mut allocations, 0x101, k.pairs.iter().map(pair_bytes).collect());
    put_vec(&mut b[0x30..0x48], &mut allocations, 0x102, k.history.iter().map(pair_bytes).collect());
    let prices: Vec<_> = k.prices.iter().map(|(a, w)| (vec![*a; 20], w.to_le_bytes().to_vec())).collect();
    put_map(&mut b[0x48..0x68], &mut allocations, 0x103, k.price_form, &PRICES, &prices);
    for (i, w) in k.quad.iter().enumerate() {
        put(b, 0x68 + 8 * i, *w);
    }
    put(b, 0x88, k.words[0]);
    put(b, 0x90, k.words[1]);
    b[0x98..0xac].fill(k.address);
    b[0xac] = k.byte;
    // Table: capacity +0, rows +8, length +0x10, count +0x30.
    let t = 0xb0;
    put(b, t, f.rows.len() as u64 + 1);
    put(b, t + 8, if f.rows.is_empty() { 0 } else { 0x200 });
    put(b, t + 0x10, f.rows.len() as u64);
    put(b, t + 0x30, f.row_count);
    if !f.rows.is_empty() {
        let rows: Vec<u8> = f
            .rows
            .iter()
            .enumerate()
            .flat_map(|(i, r)| row_bytes(r, &mut allocations, 0x210 + 2 * i as u64))
            .collect();
        allocations.insert(0x200, rows);
    }
    let named: Vec<_> = f
        .named
        .iter()
        .enumerate()
        .map(|(i, n)| (vec![n.key; 20], named_bytes(n, &mut allocations, 0x300 + 2 * i as u64)))
        .collect();
    put_map(&mut b[0xf8..0x118], &mut allocations, 0x2ff, f.named_form, &NAMED, &named);
    let aliases: Vec<_> = f
        .aliases
        .iter()
        .enumerate()
        .map(|(i, (s, a))| (put_string(&mut allocations, 0x400 + i as u64, s), vec![*a; 20]))
        .collect();
    put_map(&mut b[0x118..0x138], &mut allocations, 0x3ff, f.alias_form, &ALIASES, &aliases);
    let outer: Vec<_> = f
        .outer
        .iter()
        .enumerate()
        .map(|(i, (a, inner, form))| {
            let entries: Vec<_> = inner
                .iter()
                .map(|(k, w)| (k.to_le_bytes().to_vec(), w.to_le_bytes().to_vec()))
                .collect();
            let mut v = vec![0; 32];
            put_map(&mut v, &mut allocations, 0x600 + i as u64, *form, &INNER, &entries);
            (vec![*a; 20], v)
        })
        .collect();
    put_map(&mut b[0x138..0x158], &mut allocations, 0x5ff, f.outer_form, &OUTER, &outer);
    // Address set (root, height, count): one leaf node.
    if f.members.is_empty() {
        b[0x158..0x170].fill(0);
    } else {
        put(b, 0x158, SET_NODE);
        put(b, 0x160, 0);
        put(b, 0x168, f.members.len() as u64);
        let mut node = vec![0x7b; 0xe8];
        node[..8].fill(0);
        node[0xe6..0xe8].copy_from_slice(&(f.members.len() as u16).to_le_bytes());
        for (i, m) in f.members.iter().enumerate() {
            node[8 + 20 * i..28 + 20 * i].fill(*m);
        }
        allocations.insert(SET_NODE, node);
    }
    put(b, 0x170, f.word);
    put(b, 0x178, f.units[0]);
    put(b, 0x180, f.units[1]);
    b[0x188] = f.byte;
    (image, allocations)
}

fn book(k: &Book) -> ReductionNode {
    let levels = (!k.levels.is_empty()).then(|| {
        branch([
            (0, with_unit(k.levels.iter().map(|l| l.unit))),
            (1, quads(k.levels.iter().map(|l| &l.quad))),
            (2, words(k.levels.iter().map(|l| l.last))),
        ])
    });
    let pairs = |ps: &[(u64, u64)]| {
        vector(
            (!ps.is_empty()).then(|| {
                branch([(0, words(ps.iter().map(|p| p.0))), (1, words(ps.iter().map(|p| p.1)))])
            }),
            ps.len(),
        )
    };
    branch([
        (0, quads([&k.quad].into_iter())),
        (1, branch([(0, vector(levels, k.levels.len())), (1, pairs(&k.pairs))])),
        (2, words([k.words[0]])),
        (3, words([k.words[1]])),
        (4, leaf(&[k.address; 20])),
        (
            5,
            map(
                k.prices.iter().flat_map(|p| [p.0; 20]).collect(),
                (!k.prices.is_empty()).then(|| words(k.prices.iter().map(|p| p.1))),
                words([k.prices.len() as u64]),
            ),
        ),
        (6, branch([(0, pairs(&k.history))])),
        (7, leaf(&[k.byte])),
    ])
}

fn records(rows: &[Row]) -> ReductionNode {
    let holders: Vec<u8> = rows.iter().filter_map(|r| r.holder).flat_map(|a| [a; 20]).collect();
    let details: Vec<&Detail> = rows.iter().filter_map(|r| r.detail.as_ref()).collect();
    let bands: Vec<&Band> = details.iter().filter_map(|d| d.band.as_ref()).collect();
    let detail = (!details.is_empty()).then(|| {
        branch([
            (0, quads(details.iter().map(|d| &d.quad))),
            (1, words(details.iter().map(|d| d.f20))),
            (
                2,
                option(
                    &details.iter().map(|d| d.band.is_some()).collect::<Vec<_>>(),
                    (!bands.is_empty()).then(|| {
                        branch([
                            (0, quads(bands.iter().map(|b| &b.low))),
                            (1, quads(bands.iter().map(|b| &b.high))),
                            (2, days(bands.iter().map(|b| b.date))),
                        ])
                    }),
                ),
            ),
            (3, words(details.iter().map(|d| d.f70))),
        ])
    });
    let shares: Vec<&(u8, u64)> = rows.iter().flat_map(|r| r.shares.iter()).collect();
    let starts: Vec<u32> = rows.iter().map(|r| r.start).filter(|d| *d != 0).collect();
    let epochs: Vec<&(u64, [u64; 6])> = rows.iter().flat_map(|r| r.epochs.iter()).collect();
    branch([
        (
            0,
            option(
                &rows.iter().map(|r| r.holder.is_some()).collect::<Vec<_>>(),
                (!holders.is_empty()).then(|| leaf(&holders)),
            ),
        ),
        (
            1,
            option(&rows.iter().map(|r| r.detail.is_some()).collect::<Vec<_>>(), detail),
        ),
        (
            2,
            map(
                shares.iter().flat_map(|s| [s.0; 20]).collect(),
                (!shares.is_empty()).then(|| words(shares.iter().map(|s| s.1))),
                words(rows.iter().map(|r| r.shares.len() as u64)),
            ),
        ),
        (
            3,
            option(
                &rows.iter().map(|r| r.start != 0).collect::<Vec<_>>(),
                (!starts.is_empty()).then(|| days(starts)),
            ),
        ),
        (
            4,
            map(
                epochs.iter().flat_map(|e| e.0.to_le_bytes()).collect(),
                (!epochs.is_empty()).then(|| {
                    branch(
                        [(0, words(epochs.iter().map(|e| e.1[0])))].into_iter().chain(
                            (1..6).map(|i| (i as u64, with_unit(epochs.iter().map(|e| e.1[i])))),
                        ),
                    )
                }),
                words(rows.iter().map(|r| r.epochs.len() as u64)),
            ),
        ),
    ])
}

fn named(ns: &[Named]) -> ReductionNode {
    let stamps: Vec<&(u8, Clock)> = ns.iter().flat_map(|n| n.stamps.iter()).collect();
    let values = (!ns.is_empty()).then(|| {
        branch([
            (0, strings(ns.iter().map(|n| n.name))),
            (1, words(ns.iter().map(|n| n.words[0]))),
            (
                2,
                map(
                    stamps.iter().flat_map(|s| [s.0; 20]).collect(),
                    (!stamps.is_empty()).then(|| branch([(0, clocks(stamps.iter().map(|s| s.1)))])),
                    words(ns.iter().map(|n| n.stamps.len() as u64)),
                ),
            ),
            (3, words(ns.iter().map(|n| n.words[1]))),
            (4, words(ns.iter().map(|n| n.words[2]))),
        ])
    });
    map(ns.iter().flat_map(|n| [n.key; 20]).collect(), values, words([ns.len() as u64]))
}

fn expected(f: &Fixture) -> ReductionNode {
    let mut set = Vec::new();
    if !f.members.is_empty() {
        set.push((0, leaf(&f.members.iter().flat_map(|m| [*m; 20]).collect::<Vec<_>>())));
    }
    set.push((1, words([f.members.len() as u64])));
    let inner: Vec<&(u64, u64)> = f.outer.iter().flat_map(|o| o.1.iter()).collect();
    let outer_values = (!f.outer.is_empty()).then(|| {
        map(
            inner.iter().flat_map(|e| e.0.to_le_bytes()).collect(),
            (!inner.is_empty()).then(|| with_unit(inner.iter().map(|e| e.1))),
            words(f.outer.iter().map(|o| o.1.len() as u64)),
        )
    });
    branch([
        (0, book(&f.book)),
        (1, branch(set)),
        (
            2,
            map(
                f.rows.iter().flat_map(|r| [r.key; 20]).collect(),
                (!f.rows.is_empty()).then(|| records(&f.rows)),
                words([f.row_count]),
            ),
        ),
        (3, named(&f.named)),
        (
            4,
            map(
                f.aliases.iter().flat_map(|a| {
                    let mut v = (a.0.len() as u64).to_le_bytes().to_vec();
                    v.extend(a.0.as_bytes());
                    v
                }).collect(),
                (!f.aliases.is_empty()).then(|| leaf(&f.aliases.iter().flat_map(|a| [a.1; 20]).collect::<Vec<_>>())),
                words([f.aliases.len() as u64]),
            ),
        ),
        (5, words([f.word])),
        (6, with_unit([f.units[0]])),
        (7, with_unit([f.units[1]])),
        (
            8,
            map(f.outer.iter().flat_map(|o| [o.0; 20]).collect(), outer_values, words([f.outer.len() as u64])),
        ),
        (9, leaf(&[f.byte])),
    ])
}

fn empty() -> Fixture {
    let none = Form::Ring { cap: 0, head: 0 };
    Fixture {
        book: Book {
            quad: [0; 4],
            levels: vec![],
            pairs: vec![],
            words: [0; 2],
            address: 0,
            prices: vec![],
            price_form: none,
            history: vec![],
            byte: 0,
        },
        members: vec![],
        rows: vec![],
        row_count: 0,
        named: vec![],
        named_form: none,
        aliases: vec![],
        alias_form: none,
        word: 0,
        units: [0; 2],
        outer: vec![],
        outer_form: none,
        byte: 0,
    }
}

const WRAP: Form = Form::Ring { cap: 4, head: 3 };

fn row(k: u64, form: Form) -> Row {
    Row {
        key: 0x40 + k as u8,
        holder: (k % 2 == 1).then_some(0x90 + k as u8),
        detail: (k != 2).then(|| Detail {
            quad: [k + 1, k + 2, k + 3, k + 4],
            f20: k + 5,
            band: (k != 3).then(|| Band {
                low: [k + 6, k + 7, k + 8, k + 9],
                high: [k + 10, k + 11, k + 12, k + 13],
                date: DATES[k as usize].0,
            }),
            f70: k + 14,
        }),
        shares: (0..k).map(|i| (0x20 + (k * 4 + i) as u8, 100 * k + i)).collect(),
        share_form: form,
        start: if k == 1 { 0 } else { DATES[(k as usize + 2) % 6].0 },
        epochs: (0..3 - k.min(3)).map(|i| (7 * k + i, [k, i, k + i, 5, 6, k * i])).collect(),
        epoch_form: form,
    }
}

fn full(form: Form) -> Fixture {
    Fixture {
        book: Book {
            quad: [0x3ff0_0000_0000_0000, 2, 3, 4],
            levels: vec![
                Level { quad: [1, 2, 3, 4], unit: 5, last: 6 },
                Level { quad: [7, 8, 9, 10], unit: 11, last: 12 },
            ],
            pairs: vec![(13, 14), (15, 16), (17, 18)],
            words: [19, 20],
            address: 0xab,
            prices: vec![(0x01, 21), (0x07, 22), (0x03, 23)],
            price_form: form,
            history: vec![(24, 25)],
            byte: 1,
        },
        members: vec![2, 5, 9],
        rows: vec![row(0, form), row(1, form), row(2, form), row(3, form)],
        row_count: 17,
        named: vec![
            Named {
                key: 0xc1,
                name: "alpha",
                words: [31, 32, 33],
                stamps: vec![(0x11, (DATES[0].0 as i32, 5, 6)), (0x12, (DATES[1].0 as i32, 7, 8))],
                stamp_form: form,
            },
            Named { key: 0xc2, name: "", words: [34, 35, 36], stamps: vec![], stamp_form: WRAP },
            Named {
                key: 0xc0,
                name: "gamma δ",
                words: [37, 38, 39],
                stamps: vec![(0x13, (DATES[2].0 as i32, 9, 10))],
                stamp_form: form,
            },
        ],
        named_form: form,
        aliases: vec![("zz", 0x61), ("ab", 0x62), ("", 0x63)],
        alias_form: form,
        word: 40,
        units: [41, 42],
        outer: vec![
            (0xd1, vec![(3, 43), (1, 44)], form),
            (0xd2, vec![], WRAP),
            (0xd0, vec![(9, 45)], form),
        ],
        outer_form: form,
        byte: 0,
    }
}

#[test]
fn zero_image_reads_the_empty_tracker() {
    let mut image = vec![0; 0x42c8];
    image[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    assert_eq!(ftr(&image, &Allocations::new()), Some(expected(&empty())));
    assert!(known(&image, &Allocations::new()).contains(&3));
}

#[test]
fn populated_tracker_streams_every_column_in_visit_order() {
    let f = full(WRAP);
    let (image, allocations) = build(&f);
    let got = ftr(&image, &allocations).unwrap();
    assert_eq!(got, expected(&f));
    // Row order is the stream order.
    let mut g = full(WRAP);
    g.book.levels.reverse();
    g.book.prices.reverse();
    g.rows.reverse();
    g.named.reverse();
    g.aliases.reverse();
    g.outer.reverse();
    let (image, allocations) = build(&g);
    let other = ftr(&image, &allocations).unwrap();
    assert_eq!(other, expected(&g));
    assert_ne!(other, got);
}

#[test]
fn tree_and_ring_forms_agree() {
    let (image, allocations) = build(&full(WRAP));
    let want = ftr(&image, &allocations).unwrap();
    for form in [Form::Tree, Form::Ring { cap: 5, head: 2 }, Form::Ring { cap: 8, head: 0 }] {
        let (image, allocations) = build(&full(form));
        assert_eq!(ftr(&image, &allocations).as_ref(), Some(&want));
    }
}

#[test]
fn option_payloads_appear_only_once_some_record_has_one() {
    let mut f = full(WRAP);
    for r in &mut f.rows {
        r.holder = None;
        r.start = 0;
        if let Some(d) = &mut r.detail {
            d.band = None;
        }
    }
    let (image, allocations) = build(&f);
    let got = ftr(&image, &allocations).unwrap();
    assert_eq!(got, expected(&f));
    let ReductionNode::Nested(top) = &got else { panic!() };
    let ReductionNode::Nested(table) = &top[2].value else { panic!() };
    let ReductionNode::Nested(record) = &table[1].value else { panic!() };
    for i in [0, 3] {
        let ReductionNode::Nested(o) = &record[i].value else { panic!() };
        assert_eq!(o.iter().map(|r| r.index).collect::<Vec<_>>(), [1]);
    }
}

#[test]
fn date_leaves_are_the_executed_day_numbers() {
    // A record holding each pinned date once, through the start option.
    let mut f = full(WRAP);
    f.rows = DATES
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let mut r = row(0, WRAP);
            r.key = i as u8;
            r.start = d.0;
            r
        })
        .collect();
    let (image, allocations) = build(&f);
    let got = ftr(&image, &allocations).unwrap();
    assert_eq!(got, expected(&f));
    let ReductionNode::Nested(top) = &got else { panic!() };
    let ReductionNode::Nested(table) = &top[2].value else { panic!() };
    let ReductionNode::Nested(record) = &table[1].value else { panic!() };
    let ReductionNode::Nested(start) = &record[3].value else { panic!() };
    let stream: Vec<u8> = [738985i32, 719163, 739616, -1444, 1, -220]
        .into_iter()
        .flat_map(i32::to_le_bytes)
        .collect();
    assert_eq!(start[0].value, leaf(&stream));
}

#[test]
fn unread_bytes_are_ignored_and_read_bytes_are_not() {
    let f = full(WRAP);
    let (image, allocations) = build(&f);
    let want = ftr(&image, &allocations).unwrap();
    let at = ftr_offset();
    // ftr padding and words the visitors do not read: the book pad, the
    // vector capacities, the table capacity and its words +0x18..+0x30,
    // the tail pad.
    for off in [0xad, 0xaf, 0x0, 0x18, 0x30, 0xb0, 0xc8, 0xd8, 0xdf, 0x189, 0x18f] {
        let mut changed = image.clone();
        changed[at + off] ^= 0x5a;
        assert_eq!(ftr(&changed, &allocations).as_ref(), Some(&want), "ftr +{off:#x}");
    }
    // Row bytes outside every field: +0x74..+0x78, +0xd9..+0xe8, +0xfc.
    for off in [0x74, 0x77, 0xd9, 0xe7, 0xfc, 0xff] {
        let mut a = allocations.clone();
        a.get_mut(&0x200).unwrap()[0x100 + off] ^= 0x5a;
        assert_eq!(ftr(&image, &a).as_ref(), Some(&want), "row +{off:#x}");
    }
    // 0x141bdb0 ignores the four flag bits of a packed date.
    let mut a = allocations.clone();
    a.get_mut(&0x200).unwrap()[0x100 + 0x70] ^= 0x0f;
    assert_eq!(ftr(&image, &a).as_ref(), Some(&want), "date flags");
    // The 0x4513cf0 payload of a row whose band is None is not read.
    let mut a = allocations.clone();
    a.get_mut(&0x200).unwrap()[0x300 + 0x30] ^= 0x5a;
    assert_eq!(ftr(&image, &a).as_ref(), Some(&want), "None band");
    // Read bytes change the tree.
    for off in [0x10, 0x28, 0x40, 0x48 + 0x18, 0x68, 0x80, 0x88, 0x97, 0x98, 0xab, 0xac, 0xb8, 0xc0, 0xe0,
                0xf8 + 0x18, 0x118 + 0x18, 0x138 + 0x18, 0x158, 0x168, 0x170, 0x178, 0x180, 0x188] {
        let mut changed = image.clone();
        changed[at + off] ^= 0x01;
        assert_ne!(ftr(&changed, &allocations).as_ref(), Some(&want), "ftr +{off:#x}");
    }
    for off in [0x8, 0x28, 0x30, 0x68, 0x71, 0x78, 0xc0, 0xc5, 0xd8, 0xe8, 0xfb] {
        let mut a = allocations.clone();
        a.get_mut(&0x200).unwrap()[0x100 + off] ^= 0x01;
        let got = ftr(&image, &a);
        assert!(got.is_some() && got.as_ref() != Some(&want), "row +{off:#x}");
    }
}

#[test]
fn corruptions_leave_only_ftr_unknown() {
    let f = full(WRAP);
    let (image, allocations) = build(&f);
    let at = ftr_offset();
    let all = known(&image, &allocations);
    assert!(all.contains(&3));
    type Edit = Box<dyn Fn(&mut Vec<u8>, &mut Allocations)>;
    fn e(f: impl Fn(&mut Vec<u8>, &mut Allocations) + 'static) -> Edit {
        Box::new(f)
    }
    let edits: Vec<(&str, Edit)> = vec![
        ("table rows null", e(move |i, _| i[at + 0xb8..at + 0xc0].fill(0))),
        ("table short", e(|_, a| a.get_mut(&0x200).unwrap().truncate(0x3ff))),
        ("duplicate row key", e(|_, a| a.get_mut(&0x200).unwrap()[0x1e8..0x1fc].fill(0x40))),
        ("holder tag 2", e(|_, a| a.get_mut(&0x200).unwrap()[0xc4] = 2)),
        ("detail tag 2", e(|_, a| a.get_mut(&0x200).unwrap()[0] = 2)),
        ("vector null", e(move |i, _| i[at + 8..at + 0x10].fill(0))),
        ("vector short", e(|_, a| a.get_mut(&0x102).unwrap().truncate(8))),
        ("price buffer missing", e(|_, a| drop(a.remove(&0x103)))),
        ("alias not UTF-8", e(|_, a| a.get_mut(&0x400).unwrap()[0] = 0xff)),
        ("alias duplicate", e(|_, a| a.get_mut(&0x401).unwrap().copy_from_slice(b"zz"))),
        ("name missing", e(|_, a| drop(a.remove(&0x300)))),
        ("set node missing", e(|_, a| drop(a.remove(&SET_NODE)))),
        ("set count", e(move |i, _| i[at + 0x168] = 4)),
        ("outer len over capacity", e(move |i, _| i[at + 0x150] = 9)),
        ("inner buffer missing", e(|_, a| drop(a.remove(&0x600)))),
    ];
    for (name, edit) in edits {
        let (mut i, mut a) = (image.clone(), allocations.clone());
        edit(&mut i, &mut a);
        let got: Vec<_> = known(&i, &a);
        let want: Vec<_> = all.iter().copied().filter(|c| *c != 3).collect();
        assert_eq!(got, want, "{name}");
        assert!(report(&i, &a).to_string().contains("[0.3] ftr"), "{name}");
    }
}
