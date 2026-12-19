//! Locus child 12 (`vlt`) read from a compact Exchange image with borrowed
//! allocation images. Expected trees are built from independently stated
//! Vault records, column by column, following packet
//! RE-009-i11359-compact-locus-vlt: [0] Address stream, [1] the thirteen
//! Vault columns, [2] vault count. The field offset comes from the pinned
//! capture table, not from the implementation.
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

fn vlt_offset() -> usize {
    let row = CAPTURES
        .lines()
        .find(|line| line.starts_with("0.12\t"))
        .unwrap();
    let cols: Vec<_> = row.split('\t').collect();
    assert_eq!(cols[1], "vlt");
    assert_eq!(cols[4], "0x3c64570");
    usize::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap()
}

fn compact_image() -> Vec<u8> {
    let mut bytes = vec![0; 0x42c8];
    bytes[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    bytes
}

fn put(b: &mut [u8], at: usize, words: &[u64]) {
    for (i, w) in words.iter().enumerate() {
        b[at + 8 * i..at + 8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
}

type Allocations = BTreeMap<u64, Vec<u8>>;

fn report(image: &[u8], allocations: &Allocations) -> Node115RootReport {
    let borrowed: BTreeMap<u64, &[u8]> = allocations
        .iter()
        .map(|(k, v)| (*k, v.as_slice()))
        .collect();
    Node115RootReport::from_compact_exchange_with_allocations(image, HEIGHT, &borrowed).unwrap()
}

fn vlt(image: &[u8], allocations: &Allocations) -> Option<ReductionNode> {
    report(image, allocations)
        .locus_children()
        .nth(12)
        .unwrap()
        .capture
        .cloned()
}

fn leaf(bytes: &[u8]) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(bytes))
}

fn branch(rows: impl IntoIterator<Item = (u64, ReductionNode)>) -> ReductionNode {
    ReductionNode::Nested(
        rows.into_iter()
            .map(|(index, value)| ReductionRow { index, value })
            .collect(),
    )
}

/// (date word, seconds, fraction); the low date nibble is a flag.
type Clock = (i32, u32, u32);

fn clock_bytes(c: Clock) -> [u8; 12] {
    let mut b = [0; 12];
    b[..4].copy_from_slice(&c.0.to_le_bytes());
    b[4..8].copy_from_slice(&c.1.to_le_bytes());
    b[8..].copy_from_slice(&c.2.to_le_bytes());
    b
}

fn clock_leaf_bytes(c: Clock) -> Vec<u8> {
    PackedDateTime {
        date: c.0,
        secs: c.1,
        frac: c.2,
    }
    .leaf_bytes()
    .to_vec()
}

#[derive(Clone)]
struct Follower {
    key: u8,
    ownership: f64,
    shares: u64,
    ledger: u64,
    entry: Clock,
    deposit: Clock,
}

#[derive(Clone)]
struct Vault {
    key: u8,
    name: &'static str,
    description: &'static str,
    create_time: Clock,
    vault_user: u8,
    leader: u8,
    followers: Vec<Follower>,
    commission: f64,
    is_closed: u8,
    lockup: f64,
    allow_deposits: u8,
    /// (tag, children); children only for tag 2.
    relationship: (u64, Vec<u8>),
    always_close: u8,
    status: u8,
}

/// Allocation IDs: fixtures place every buffer at a distinct ID.
struct Heap {
    allocations: Allocations,
    next: u64,
}

impl Heap {
    fn new() -> Self {
        Self {
            allocations: BTreeMap::new(),
            next: 0x10_000,
        }
    }
    fn alloc(&mut self, bytes: Vec<u8>) -> u64 {
        self.next += 0x10_000;
        self.allocations.insert(self.next, bytes);
        self.next
    }
    fn string(&mut self, s: &str) -> [u64; 3] {
        // Capacity is not read; set it apart from the length.
        if s.is_empty() {
            [7, 0, 0]
        } else {
            [
                s.len() as u64 + 3,
                self.alloc(s.as_bytes().to_vec()),
                s.len() as u64,
            ]
        }
    }
}

/// Follower map row (0x48): key, 0xee padding, 48-byte value at +0x18.
fn follower_value(f: &Follower) -> Vec<u8> {
    let mut v = vec![0x5a; 0x30];
    v[..8].copy_from_slice(&f.ownership.to_bits().to_le_bytes());
    v[8..0x10].copy_from_slice(&f.shares.to_le_bytes());
    v[0x10..0x18].copy_from_slice(&f.ledger.to_le_bytes());
    v[0x18..0x24].copy_from_slice(&clock_bytes(f.entry));
    v[0x24..0x30].copy_from_slice(&clock_bytes(f.deposit));
    v
}

/// One Address set leaf node: parent 0, members at 8+20*i, length +0xe6.
fn set_node(members: &[u8]) -> Vec<u8> {
    let mut b = vec![0x6b; 0xe8];
    put(&mut b, 0, &[0]);
    for (i, m) in members.iter().enumerate() {
        b[8 + 20 * i..28 + 20 * i].fill(*m);
    }
    b[0xe6..0xe8].copy_from_slice(&(members.len() as u16).to_le_bytes());
    b
}

/// 0xb8-byte Vault value; follower map in ring form (wrapped when it
/// holds more than one row) unless `follower_tree` is set.
fn vault_value(v: &Vault, heap: &mut Heap, follower_tree: bool) -> Vec<u8> {
    let mut b = vec![0x33; 0xb8];
    let (tag, children) = &v.relationship;
    put(&mut b, 0, &[*tag]);
    if *tag == 2 {
        let root = if children.is_empty() {
            0
        } else {
            heap.alloc(set_node(children))
        };
        put(&mut b, 8, &[root, 0, children.len() as u64]);
    }
    let name = heap.string(v.name);
    put(&mut b, 0x20, &name);
    let description = heap.string(v.description);
    put(&mut b, 0x38, &description);
    let n = v.followers.len() as u64;
    if follower_tree && n > 0 {
        let mut node = vec![0x44; 0x2f8];
        put(&mut node, 0x210, &[0]);
        for (i, f) in v.followers.iter().enumerate() {
            node[0x30 * i..0x30 * (i + 1)].copy_from_slice(&follower_value(f));
            node[0x218 + 20 * i..0x22c + 20 * i].fill(f.key);
        }
        node[0x2f6..0x2f8].copy_from_slice(&(n as u16).to_le_bytes());
        let root = heap.alloc(node);
        put(&mut b, 0x50, &[TREE, root, 0, n]);
    } else if n > 0 {
        // Capacity n+1, head n: the first row sits in the last slot.
        let cap = n + 1;
        let mut buf = vec![0x99; 0x48 * cap as usize];
        for (i, f) in v.followers.iter().enumerate() {
            let slot = ((n + i as u64) % cap) as usize;
            let row = &mut buf[0x48 * slot..0x48 * (slot + 1)];
            row[..20].fill(f.key);
            row[0x18..].copy_from_slice(&follower_value(f));
        }
        let id = heap.alloc(buf);
        put(&mut b, 0x50, &[cap, id, n, n]);
    } else {
        put(&mut b, 0x50, &[0, 8, 0, 0]);
    }
    put(&mut b, 0x70, &[v.commission.to_bits(), v.lockup.to_bits()]);
    b[0x80..0x8c].copy_from_slice(&clock_bytes(v.create_time));
    b[0x8c..0xa0].fill(v.vault_user);
    b[0xa0..0xb4].fill(v.leader);
    b[0xb4] = v.is_closed;
    b[0xb5] = v.allow_deposits;
    b[0xb6] = v.always_close;
    b[0xb7] = v.status;
    b
}

/// Ring form: capacity n+1, head 1, so the visit wraps when n > 1.
fn ring_fixture(vaults: &[Vault]) -> (Vec<u8>, Allocations) {
    let mut heap = Heap::new();
    let mut image = compact_image();
    let n = vaults.len() as u64;
    if n > 0 {
        let cap = n + 1;
        let mut buf = vec![0x77; 0xd0 * cap as usize];
        for (i, v) in vaults.iter().enumerate() {
            let slot = ((1 + i as u64) % cap) as usize;
            let value = vault_value(v, &mut heap, false);
            let row = &mut buf[0xd0 * slot..0xd0 * (slot + 1)];
            row[..20].fill(v.key);
            row[0x18..].copy_from_slice(&value);
        }
        let id = heap.alloc(buf);
        put(&mut image, vlt_offset(), &[cap, id, 1, n]);
    }
    (image, heap.allocations)
}

/// Tree form: one leaf node, values at 8+0xb8*i, keys at 0x7f0+20*i.
fn tree_fixture(vaults: &[Vault]) -> (Vec<u8>, Allocations) {
    let mut heap = Heap::new();
    let mut image = compact_image();
    let mut node = vec![0x55; 0x8d0];
    put(&mut node, 0, &[0]);
    for (i, v) in vaults.iter().enumerate() {
        let value = vault_value(v, &mut heap, true);
        node[8 + 0xb8 * i..8 + 0xb8 * (i + 1)].copy_from_slice(&value);
        node[0x7f0 + 20 * i..0x804 + 20 * i].fill(v.key);
    }
    node[0x8ce..0x8d0].copy_from_slice(&(vaults.len() as u16).to_le_bytes());
    let root = heap.alloc(node);
    put(
        &mut image,
        vlt_offset(),
        &[TREE, root, 0, vaults.len() as u64],
    );
    (image, heap.allocations)
}

fn cat<T>(items: &[T], f: impl Fn(&T) -> Vec<u8>) -> Vec<u8> {
    items.iter().flat_map(f).collect()
}

fn string_bytes(s: &str) -> Vec<u8> {
    let mut b = (s.len() as u64).to_le_bytes().to_vec();
    b.extend_from_slice(s.as_bytes());
    b
}

fn unit() -> ReductionNode {
    leaf(&[])
}

/// The expected `vlt` subtree, column by column.
fn expected(vaults: &[Vault]) -> ReductionNode {
    let count = leaf(&(vaults.len() as u64).to_le_bytes());
    if vaults.is_empty() {
        return branch([(2, count)]);
    }
    let followers: Vec<Follower> = vaults.iter().flat_map(|v| v.followers.clone()).collect();
    let mut follower_map = Vec::new();
    if !followers.is_empty() {
        follower_map.push((0, leaf(&cat(&followers, |f| vec![f.key; 20]))));
        follower_map.push((
            1,
            branch([
                (
                    0,
                    branch([
                        (
                            0,
                            leaf(&cat(&followers, |f| {
                                f.ownership.to_bits().to_le_bytes().to_vec()
                            })),
                        ),
                        (
                            1,
                            branch([
                                (
                                    0,
                                    leaf(&cat(&followers, |f| f.shares.to_le_bytes().to_vec())),
                                ),
                                (1, unit()),
                            ]),
                        ),
                    ]),
                ),
                (
                    1,
                    branch([
                        (
                            0,
                            leaf(&cat(&followers, |f| f.ledger.to_le_bytes().to_vec())),
                        ),
                        (1, unit()),
                    ]),
                ),
                (2, leaf(&cat(&followers, |f| clock_leaf_bytes(f.entry)))),
                (3, leaf(&cat(&followers, |f| clock_leaf_bytes(f.deposit)))),
            ]),
        ));
    }
    follower_map.push((
        2,
        leaf(&cat(vaults, |v| {
            (v.followers.len() as u64).to_le_bytes().to_vec()
        })),
    ));
    let parents: Vec<&Vault> = vaults.iter().filter(|v| v.relationship.0 == 2).collect();
    let mut relationship = Vec::new();
    if !parents.is_empty() {
        let members: Vec<u8> = parents
            .iter()
            .flat_map(|v| v.relationship.1.iter().flat_map(|m| [*m; 20]))
            .collect();
        let mut set = Vec::new();
        if !members.is_empty() {
            set.push((0, leaf(&members)));
        }
        set.push((
            1,
            leaf(&cat(&parents, |v| {
                (v.relationship.1.len() as u64).to_le_bytes().to_vec()
            })),
        ));
        relationship.push((0, branch(set)));
    }
    relationship.push((
        1,
        leaf(&cat(vaults, |v| v.relationship.0.to_le_bytes().to_vec())),
    ));
    let columns = branch([
        (0, leaf(&cat(vaults, |v| string_bytes(v.name)))),
        (1, leaf(&cat(vaults, |v| string_bytes(v.description)))),
        (2, leaf(&cat(vaults, |v| clock_leaf_bytes(v.create_time)))),
        (3, leaf(&cat(vaults, |v| vec![v.vault_user; 20]))),
        (4, leaf(&cat(vaults, |v| vec![v.leader; 20]))),
        (5, branch(follower_map)),
        (
            6,
            leaf(&cat(vaults, |v| {
                v.commission.to_bits().to_le_bytes().to_vec()
            })),
        ),
        (7, leaf(&cat(vaults, |v| vec![v.is_closed]))),
        (
            8,
            leaf(&cat(vaults, |v| v.lockup.to_bits().to_le_bytes().to_vec())),
        ),
        (9, leaf(&cat(vaults, |v| vec![v.allow_deposits]))),
        (10, branch(relationship)),
        (11, leaf(&cat(vaults, |v| vec![v.always_close]))),
        (
            12,
            branch([(
                0,
                leaf(&cat(vaults, |v| u64::from(v.status).to_le_bytes().to_vec())),
            )]),
        ),
    ]);
    branch([
        (0, leaf(&cat(vaults, |v| vec![v.key; 20]))),
        (1, columns),
        (2, count),
    ])
}

fn follower(key: u8, k: u32) -> Follower {
    Follower {
        key,
        ownership: 0.25 * f64::from(k),
        shares: 0x0102_0304_0506_0700 + u64::from(k),
        ledger: 0x1112_1314_1516_1700 + u64::from(k),
        entry: ((2024 << 13) | (10 << 4) | 0xf, 3600 * k, 0x8000_0000 | k),
        deposit: ((2025 << 13) | (k as i32) << 4, 59 + k, k),
    }
}

fn parent() -> Vault {
    Vault {
        key: 0xa1,
        name: "Alpha Vault",
        description: "",
        create_time: ((2023 << 13) | (200 << 4) | 0x3, 86_399, 0x8000_0001),
        vault_user: 0xb1,
        leader: 0xc1,
        followers: vec![follower(0xd1, 1), follower(0xd2, 2)],
        commission: 0.1,
        is_closed: 0,
        lockup: 345_600.0,
        allow_deposits: 1,
        relationship: (2, vec![0xe1, 0xe2]),
        always_close: 1,
        status: 1,
    }
}

fn child() -> Vault {
    Vault {
        key: 0xa2,
        name: "",
        description: "child of alpha",
        create_time: ((2024 << 13) | (1 << 4), 0, 0),
        vault_user: 0xb2,
        leader: 0xc2,
        followers: vec![],
        commission: -0.0,
        is_closed: 1,
        lockup: 0.0,
        allow_deposits: 0,
        relationship: (1, vec![]),
        always_close: 0,
        status: 0,
    }
}

#[test]
fn empty_map_hashes_only_the_vault_count() {
    assert_eq!(vlt_offset(), 0xa18);
    assert_eq!(vlt(&compact_image(), &BTreeMap::new()), Some(expected(&[])));
}

#[test]
fn wrapped_ring_of_two_vaults_streams_each_column() {
    let vaults = [parent(), child()];
    let (image, allocations) = ring_fixture(&vaults);
    let got = vlt(&image, &allocations).unwrap();
    assert_eq!(got, expected(&vaults));
    // The visit order is the ring order, not the key order.
    let (image, allocations) = ring_fixture(&[child(), parent()]);
    assert_eq!(
        vlt(&image, &allocations),
        Some(expected(&[child(), parent()]))
    );
    assert_ne!(vlt(&image, &allocations), Some(got));
}

#[test]
fn followers_and_parent_sets_share_one_destination_across_vaults() {
    let mut second = parent();
    second.key = 0xa3;
    second.followers = vec![follower(0xd1, 3)];
    second.relationship = (2, vec![]);
    let mut normal = child();
    normal.relationship = (0, vec![]);
    let vaults = [parent(), normal, second];
    let (image, allocations) = ring_fixture(&vaults);
    assert_eq!(vlt(&image, &allocations), Some(expected(&vaults)));
}

#[test]
fn vaults_without_followers_or_parents_omit_those_branches() {
    let mut a = child();
    a.key = 0xa4;
    a.relationship = (0, vec![]);
    let vaults = [a, child()];
    let (image, allocations) = ring_fixture(&vaults);
    let got = vlt(&image, &allocations).unwrap();
    assert_eq!(got, expected(&vaults));
    let ReductionNode::Nested(rows) = &got else {
        panic!()
    };
    let ReductionNode::Nested(columns) = &rows[1].value else {
        panic!()
    };
    // Follower map: count only. Relationship: tag stream only.
    assert_eq!(columns[5].value, branch([(2, leaf(&[0; 16]))]));
    let tags: Vec<u8> = [0u64, 1].iter().flat_map(|t| t.to_le_bytes()).collect();
    assert_eq!(columns[10].value, branch([(1, leaf(&tags))]));
}

#[test]
fn tree_forms_of_the_vault_and_follower_maps() {
    let mut second = child();
    second.followers = vec![follower(0xd5, 5), follower(0xd6, 6), follower(0xd7, 7)];
    let vaults = [parent(), second];
    let (image, allocations) = tree_fixture(&vaults);
    assert_eq!(vlt(&image, &allocations), Some(expected(&vaults)));
    // The ring fixture of the same records gives the same subtree.
    let (image, allocations) = ring_fixture(&vaults);
    assert_eq!(vlt(&image, &allocations), Some(expected(&vaults)));
}

/// Each corruption leaves only `[0.12] vlt` unknown.
#[test]
fn corruptions_leave_only_vlt_unknown() {
    let vaults = [parent(), child()];
    let (image, allocations) = ring_fixture(&vaults);
    let baseline = report(&image, &allocations);
    let known: Vec<_> = baseline
        .locus_children()
        .filter(|c| c.capture.is_some())
        .map(|c| c.index)
        .collect();
    assert!(known.contains(&12));
    let ring_id = u64::from_le_bytes(
        image[vlt_offset() + 8..vlt_offset() + 16]
            .try_into()
            .unwrap(),
    );
    // Vault slot 1 holds `parent()`; its value starts at 0xd0 + 0x18.
    let value = 0xd0 + 0x18;
    let edit = |f: &dyn Fn(&mut Vec<u8>, &mut Allocations)| {
        let (mut image, mut allocations) = (image.clone(), allocations.clone());
        f(&mut image, &mut allocations);
        (image, allocations)
    };
    let byte = |at: usize, b: u8| {
        edit(&move |_: &mut Vec<u8>, a: &mut Allocations| {
            a.get_mut(&ring_id).unwrap()[value + at] = b;
        })
    };
    let name_id = u64::from_le_bytes(
        allocations[&ring_id][value + 0x28..value + 0x30]
            .try_into()
            .unwrap(),
    );
    let followers_id = u64::from_le_bytes(
        allocations[&ring_id][value + 0x58..value + 0x60]
            .try_into()
            .unwrap(),
    );
    let set_id = u64::from_le_bytes(
        allocations[&ring_id][value + 8..value + 0x10]
            .try_into()
            .unwrap(),
    );
    let cases = [
        ("is_closed 2", byte(0xb4, 2)),
        ("allow_deposits 2", byte(0xb5, 2)),
        ("always_close 2", byte(0xb6, 2)),
        ("status 2", byte(0xb7, 2)),
        ("relationship tag 3", byte(0, 3)),
        (
            "missing name buffer",
            edit(&|_, a| {
                a.remove(&name_id);
            }),
        ),
        (
            "name not UTF-8",
            edit(&|_, a| {
                a.get_mut(&name_id).unwrap()[0] = 0xff;
            }),
        ),
        (
            "duplicate follower key",
            edit(&|_, a| {
                // Ring slots 2 then 0: give slot 0 the key of slot 2.
                a.get_mut(&followers_id).unwrap()[..20].fill(0xd1);
            }),
        ),
        (
            "follower count above the tree",
            edit(&|_, a| {
                a.get_mut(&ring_id).unwrap()[value + 0x68] = 4;
            }),
        ),
        (
            "parent set count mismatch",
            edit(&|_, a| {
                a.get_mut(&ring_id).unwrap()[value + 0x18] = 3;
            }),
        ),
        (
            "missing parent set node",
            edit(&|_, a| {
                a.remove(&set_id);
            }),
        ),
        (
            "duplicate vault key",
            edit(&|_, a| {
                // Slot 2 holds `child()`; give it the key of slot 1.
                a.get_mut(&ring_id).unwrap()[0x1a0..0x1b4].fill(0xa1);
            }),
        ),
    ];
    for (what, (image, allocations)) in cases {
        let r = report(&image, &allocations);
        let now: Vec<_> = r
            .locus_children()
            .filter(|c| c.capture.is_some())
            .map(|c| c.index)
            .collect();
        let want: Vec<_> = known.iter().copied().filter(|i| *i != 12).collect();
        assert_eq!(now, want, "{what}");
    }
}
