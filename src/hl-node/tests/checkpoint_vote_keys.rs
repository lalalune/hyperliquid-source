//! Slot 39 key 5. Expected columns are constructed directly from the
//! #115 dispatch and field visitors, without using the typed reducer.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{CaptureSlot, ReductionNode as N, ReductionRow, blake3_hash};
use std::collections::BTreeMap;

const HIGH: u64 = 1 << 63;
const ROW: usize = 304;
type Store = BTreeMap<u64, Vec<u8>>;

fn put(b: &mut [u8], at: usize, words: &[u64]) {
    for (dst, w) in b[at..].chunks_exact_mut(8).zip(words) {
        dst.copy_from_slice(&w.to_le_bytes())
    }
}
fn strings(alloc: &mut Store, b: &mut [u8], at: usize, names: &[&str]) {
    for (i, name) in names.iter().enumerate() {
        let id = 1000 + alloc.len() as u64;
        let n = name.len() as u64;
        put(b, at + 24 * i, &[n + 1, id, n]);
        assert!(alloc.insert(id, name.as_bytes().into()).is_none());
    }
}

fn rows(tags: &[u64]) -> Vec<u8> {
    let mut rows = vec![0; tags.len() * ROW];
    for (b, tag) in rows.chunks_mut(ROW).zip(tags) {
        if *tag != 8 {
            put(b, 0, &[HIGH + tag]);
        }
        put(b, 176 + 112, &[(1970 << 13) | 16]);
    }
    rows
}

fn capture(rows: &[u8], head: u64, alloc: &Store) -> Node115RootReport {
    let mut image = vec![0; 0x42c8];
    put(&mut image, 0x28, &[41]);
    put(&mut image, 0x4270, &[37]);
    let n = (rows.len() / ROW) as u64;
    put(&mut image, 0x4058, &[n, 1, head, n]);
    let mut inputs: BTreeMap<u64, &[u8]> = alloc.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    inputs.insert(1, rows);
    Node115RootReport::from_compact_exchange_with_allocations(&image, 41, &inputs).unwrap()
}

fn outer(report: &Node115RootReport) -> &N {
    let Some(CaptureSlot::Value(node)) = report.slots().nth(39).unwrap().capture else {
        panic!("missing slot 39")
    };
    let mut n = node;
    for i in [1, 0] {
        let N::Nested(children) = n else {
            panic!("expected nested row")
        };
        n = &children.iter().find(|r| r.index == i).unwrap().value;
    }
    n
}
fn absent(data: &[u8], alloc: &Store) {
    let report = capture(data, 0, alloc);
    assert!(report.slots().nth(39).unwrap().capture.is_none());
    assert_eq!(report.missing_slots().count(), 1);
    assert!(report.compute_state_root().is_err());
}

fn leaf(bytes: &[u8]) -> N {
    N::Leaf(blake3_hash(bytes))
}
fn ws(values: &[u64]) -> N {
    leaf(
        &values
            .iter()
            .flat_map(|n| n.to_le_bytes())
            .collect::<Vec<_>>(),
    )
}
fn w(n: u64) -> N {
    ws(&[n])
}
fn texts(names: &[&str]) -> N {
    let mut bytes = vec![];
    for name in names {
        bytes.extend((name.len() as u64).to_le_bytes());
        bytes.extend(name.as_bytes())
    }
    leaf(&bytes)
}
fn s(v: &str) -> N {
    texts(&[v])
}
fn group(rows: impl IntoIterator<Item = (u64, N)>) -> N {
    N::Nested(
        rows.into_iter()
            .map(|(index, value)| ReductionRow { index, value })
            .collect(),
    )
}
fn dense<const C: usize>(values: [N; C]) -> N {
    group((0..).zip(values))
}
fn empty_map() -> N {
    group([(2, w(0))])
}
fn inner(tag: u64, slot: u64, n: N) -> N {
    group([(9, group([(slot, n), (18, w(tag))])), (15, w(5))])
}

#[test]
fn wrapped_ring_reaches_all_thirteen_arms_and_the_existing_outer_text_arm() {
    let mut data = rows(&(0..14).collect::<Vec<_>>());
    let mut a = Store::new();
    for (i, b) in data.chunks_mut(ROW).enumerate() {
        match i {
            0 | 5 => {
                strings(&mut a, b, 8, &["a", "bb", "c", "d"]);
                put(b, 104, &[91, 92]);
            }
            1 => {
                strings(&mut a, b, 8, &["e", "f", "g", "h"]);
                put(b, 104, &[2, 2, 2, 93]);
                let mut list = vec![0; 96];
                strings(&mut a, &mut list, 0, &["x", "y", "z", "é"]);
                a.insert(2, list);
            }
            2 => {
                strings(&mut a, b, 8, &["i", "j", "k", "l", "m", "n"]);
                put(b, 152, &[94]);
            }
            3 => {
                strings(&mut a, b, 8, &["o", "p"]);
                put(b, 56, &[95]);
            }
            4 | 6 => {
                strings(&mut a, b, 8, &["q"]);
                put(b, 32, &[u64::MAX]);
            }
            7 => {
                strings(&mut a, b, 8, &["r", "s", "t"]);
                put(b, 112, &[HIGH]);
            }
            8 => {
                strings(&mut a, b, 0, &["u", "v", "w"]);
                strings(&mut a, b, 104, &["a", "b"]);
                put(b, 152, &[1, 3, 1]);
                let mut list = vec![0; 152];
                strings(&mut a, &mut list, 0, &["m", "n", "o"]);
                put(&mut list, 104, &[HIGH + 1]);
                strings(&mut a, &mut list, 112, &["é"]);
                a.insert(3, list);
            }
            9 | 10 => {
                strings(&mut a, b, 8, &["x", "y"]);
            }
            11 => {
                strings(&mut a, b, 8, &["z"]);
                put(b, 64, &[96]);
            }
            12 => {
                put(b, 8, &[5, 4, 5]);
                let mut items = vec![];
                for j in 0..5 {
                    items.extend([j + 15, 4 - j]);
                    items.extend([j + 20; 20]);
                }
                a.insert(4, items);
            }
            13 => strings(&mut a, b, 8, &["outer"]),
            _ => unreachable!(),
        }
    }
    let pair = |x, y| dense([s(x), s(y)]);
    let array = |x, y| dense([texts(&[x, y]), w(2)]);
    let first = || dense([w(91), pair("a", "bb"), array("c", "d")]);
    let ninth = || dense([s("x"), empty_map(), s("y")]);
    let two = group([(0, array("a", "b")), (2, w(0))]);
    let one = group([(1, s("é")), (2, w(2))]);
    let inline = dense([s("u"), two, pair("v", "w"), empty_map()]);
    let nested = dense([s("m"), one, pair("n", "o"), empty_map()]);
    let addresses = leaf(&[[20; 20], [21; 20], [22; 20], [23; 20], [24; 20]].concat());
    let members = dense([
        dense([ws(&[4, 3, 2, 1, 0])]),
        addresses,
        leaf(&[15, 16, 17, 18, 19]),
    ]);
    let expected = dense([
        first(),
        dense([
            w(93),
            pair("e", "f"),
            pair("g", "h"),
            dense([dense([texts(&["x", "z"]), texts(&["y", "é"])]), w(2)]),
        ]),
        dense([w(94), s("i"), s("j"), pair("k", "l"), array("m", "n")]),
        dense([w(95), group([(1, w(0))]), pair("o", "p")]),
        w(u64::MAX),
        s("q"),
        w(92),
        first(),
        w(u64::MAX),
        s("q"),
        dense([s("r"), group([(2, w(1))]), pair("s", "t"), empty_map()]),
        dense([inline, dense([nested, w(1)])]),
        ninth(),
        ninth(),
        group([(1, w(0))]),
        w(96),
        dense([s("z"), empty_map()]),
        dense([members, w(5)]),
        ws(&[12, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]),
    ]);
    let report = capture(&data, 12, &a);
    let mut tags = [5; 14];
    tags[1] = 0;
    assert_eq!(
        outer(&report),
        &group([(0, s("outer")), (9, expected), (15, ws(&tags))])
    );
    assert!(report.compute_state_root().is_ok());
    for id in a.keys() {
        let mut bad = a.clone();
        bad.get_mut(id).unwrap().pop();
        absent(&data, &bad);
    }
}

fn half(b: &mut [u8], at: usize, value: u16) {
    b[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn text_map_tree_visits_left_parent_right_and_matches_wrapped_ring() {
    let mut data = rows(&[9]);
    let mut a = Store::new();
    // +56 is the 32-byte text map. Leaf metadata precedes the edge array.
    put(&mut data, 56, &[HIGH, 2, 1, 3]);
    for (id, parent, edge, key, val) in [
        (2, 0, 0, "b", "z"),
        (3, 2, 0, "a", "y"),
        (4, 2, 1, "c", "x"),
    ] {
        let mut node = vec![0; 0x220 + if id == 2 { 16 } else { 0 }];
        put(&mut node, 0, &[parent]);
        half(&mut node, 0x218, edge);
        half(&mut node, 0x21a, 1);
        strings(&mut a, &mut node, 8, &[key]);
        strings(&mut a, &mut node, 0x110, &[val]);
        if id == 2 {
            put(&mut node, 0x220, &[3, 4]);
        }
        a.insert(id, node);
    }
    let tree = capture(&data, 0, &a);
    let map = dense([texts(&["a", "b", "c"]), texts(&["y", "z", "x"]), w(3)]);
    assert_eq!(outer(&tree), &inner(9, 12, dense([s(""), map, s("")])));
    let mut bad = data.clone();
    for words in [
        [HIGH, 2, 1, 4],
        [HIGH, 2, 1, 2],
        [HIGH, 2, u64::MAX, 3],
        [HIGH, 0, 0, 1],
    ] {
        put(&mut bad, 56, &words);
        absent(&bad, &a);
    }
    for (id, at, new) in [
        (2, 0x220, 2),
        (2, 0x228, 3),
        (4, 0, 0),
        (4, 0x218, 0),
        (3, 0x21a, 0),
        (3, 0x21a, 12),
    ] {
        let mut bad = a.clone();
        let node = bad.get_mut(&id).unwrap();
        half(node, at, new);
        absent(&data, &bad);
    }
    for id in [2, 3, 4] {
        let mut bad = a.clone();
        bad.get_mut(&id).unwrap().pop();
        absent(&data, &bad);
    }
    let mut ring = vec![0; 144];
    strings(&mut a, &mut ring, 0, &["b", "z", "c", "x", "a", "y"]);
    a.insert(5, ring);
    put(&mut data, 56, &[3, 5, 2, 3]);
    let linear = capture(&data, 0, &a);
    assert_eq!(
        tree.compute_state_root().unwrap(),
        linear.compute_state_root().unwrap()
    );
    let mut repeated = vec![0; 96];
    strings(&mut a, &mut repeated, 0, &["k", "z", "k", "x"]);
    a.insert(5, repeated);
    put(&mut data, 56, &[2, 5, 0, 2]);
    absent(&data, &a);
}

#[test]
fn set_and_byte_map_have_distinct_leaf_layouts() {
    let mut data = rows(&[3]);
    let mut a = Store::new();
    put(&mut data, 64, &[2, 0, 2]);
    let mut set = vec![0; 0x698];
    half(&mut set, 0x692, 2);
    put(&mut set, 8 + 144, &[51]);
    put(&mut set, 8 + 152 + 144, &[52]);
    a.insert(2, set);
    let blank = texts(&["", ""]);
    let item = dense([
        ws(&[51, 52]),
        blank.clone(),
        blank.clone(),
        dense([blank.clone(), blank]),
        dense([texts(&["", "", "", ""]), ws(&[2, 2])]),
    ]);
    let record = dense([w(0), dense([item, w(2)]), dense([s(""), s("")])]);
    assert_eq!(outer(&capture(&data, 0, &a)), &inner(3, 3, record));
    put(a.get_mut(&2).unwrap(), 8 + 152 + 144, &[51]);
    absent(&data, &a);

    data = rows(&[7]);
    put(&mut data, 80, &[HIGH, 3, 0, 7]);
    put(&mut data, 112, &[HIGH]);
    let mut tags = vec![0; 0x120];
    half(&mut tags, 0x112, 7);
    strings(&mut a, &mut tags, 8, &["a", "b", "c", "d", "e", "f", "g"]);
    tags[0x114..0x11b].copy_from_slice(&[2, 4, 0, 6, 3, 1, 5]);
    a.insert(3, tags);
    let map = dense([
        texts(&["a", "b", "c", "d", "e", "f", "g"]),
        dense([ws(&[2, 4, 0, 6, 3, 1, 5])]),
        w(7),
    ]);
    let record = dense([s(""), group([(2, w(1))]), dense([s(""), s("")]), map]);
    assert_eq!(outer(&capture(&data, 0, &a)), &inner(7, 10, record));
    a.get_mut(&3).unwrap()[0x116] = 7;
    absent(&data, &a);
    let mut items = vec![0; 64];
    strings(&mut a, &mut items, 0, &["j"]);
    strings(&mut a, &mut items, 32, &["i"]);
    items[24] = 6;
    items[56] = 3;
    a.insert(4, items);
    put(&mut data, 80, &[2, 4, 1, 2]);
    let map = dense([texts(&["i", "j"]), dense([ws(&[3, 6])]), w(2)]);
    let record = dense([s(""), group([(2, w(1))]), dense([s(""), s("")]), map]);
    assert_eq!(outer(&capture(&data, 0, &a)), &inner(7, 10, record));
}

#[test]
fn duplicates_ignore_padding_and_allocation_ids_but_repeated_tags_keep_their_streams() {
    let mut data = rows(&[4, 4, 4]);
    let mut a = Store::new();
    for (i, b) in data.chunks_mut(ROW).enumerate() {
        strings(&mut a, b, 8, &["same"]);
        put(b, 32, &[i as u64]);
        b[40..176].fill(i as u8);
    }
    let inner = group([
        (4, ws(&[2, 0, 1])),
        (5, texts(&["same"; 3])),
        (18, ws(&[4; 3])),
    ]);
    assert_eq!(
        outer(&capture(&data, 2, &a)),
        &group([(9, inner), (15, ws(&[5; 3]))])
    );
    put(&mut data, ROW + 32, &[0]);
    absent(&data, &a);
    put(&mut data, ROW + 32, &[1]);
    put(&mut data, ROW + 16, &[1000]);
    absent(&data, &a);
}

#[test]
fn invalid_niches_lengths_members_and_allocation_cycles_leave_slot_missing() {
    let mut a = Store::new();
    let mut data = rows(&[8]);
    for tag in [HIGH + 8, HIGH + 18, HIGH + 20, u64::MAX] {
        put(&mut data, 0, &[tag]);
        absent(&data, &a);
    }
    put(&mut data, 0, &[0]);
    put(&mut data, 104, &[HIGH + 2]);
    absent(&data, &a);
    put(&mut data, 104, &[HIGH]);
    for words in [[1, 0, 1], [0, 1, 1], [1, 1, 1], [u64::MAX, 2, u64::MAX]] {
        put(&mut data, 152, &words);
        absent(&data, &a);
    }
    let mut data = rows(&[12]);
    put(&mut data, 8, &[1, 2, 1]);
    let mut member = vec![0; 22];
    member[1] = 5;
    a.insert(2, member);
    absent(&data, &a);
    let mut data = rows(&[4]);
    put(&mut data, 8, &[1, 3, 1]);
    absent(&data, &a);
    a.insert(3, vec![0xff]);
    absent(&data, &a);
}

// 0x4507970 -> 0x3d69d80 visits 56-byte records through 0x442e0b0.
// Its first field is a single text stream. The second is a map, shared
// with V11. Only V12 uses the distinct 22-byte vector visitor.
#[test]
fn nonempty_ten_and_eleven_visit_records_and_each_map_length() {
    let mut data = rows(&[10, 11]);
    let mut a = Store::new();
    put(&mut data, 88, &[2, 2, 2]);
    let mut items = vec![0; 112];
    strings(&mut a, &mut items, 0, &["aa"]);
    strings(&mut a, &mut items, 56, &["bb"]);
    put(&mut items, 80, &[2, 3, 1, 2]);
    let mut map = vec![0; 96];
    strings(&mut a, &mut map, 0, &["z", "last", "a", "first"]);
    a.insert(2, items);
    a.insert(3, map);
    let other = &mut data[ROW..];
    strings(&mut a, other, 8, &["cc"]);
    put(other, 32, &[1, 4, 0, 1, 99]);
    let mut pair = vec![0; 48];
    strings(&mut a, &mut pair, 0, &["d", "dd"]);
    a.insert(4, pair);
    let values = dense([texts(&["a", "z"]), texts(&["first", "last"]), ws(&[0, 2])]);
    let list = dense([dense([texts(&["aa", "bb"]), values]), w(2)]);
    let inner = group([
        (13, dense([s(""), empty_map(), s("")])),
        (14, list),
        (15, w(99)),
        (16, dense([s("cc"), dense([s("d"), s("dd"), w(1)])])),
        (18, ws(&[10, 11])),
    ]);
    assert_eq!(
        outer(&capture(&data, 0, &a)),
        &group([(9, inner), (15, ws(&[5, 5]))])
    );
    for id in [2, 3, 4] {
        let mut bad = a.clone();
        bad.get_mut(&id).unwrap().pop();
        absent(&data, &bad);
    }
}

// All 32 independent choices of ring or tree for votes, groups,
// pairs, balances and address sets should give the same complete root.
fn tracker_image(mask: u8) -> (Vec<u8>, Store) {
    let mut image = vec![0; 0x42c8];
    put(&mut image, 0x28, &[41]);
    put(&mut image, 0x4270, &[37]);
    let mut a = Store::new();
    let map = |flag: u8, id: u64, n: u64| {
        if mask & flag != 0 {
            [HIGH, id, 0, n]
        } else {
            [n, id, 0, n]
        }
    };
    let mut raw = rows(&[4, 4, 4]);
    for (i, row) in raw.chunks_exact_mut(ROW).enumerate() {
        put(row, 32, &[i as u64 + 1]);
        put(row, 176 + 56, &[i as u64 + 31]);
    }
    put(&mut raw, 176 + 24, &map(2, 20, 2));
    put(&mut raw, 176 + 72, &map(8, 40, 2));
    // The root's middle item is visited after the left leaf. The 128-byte
    // values precede the key array, and the parent pointer follows both.
    if mask & 1 == 0 {
        put(&mut image, 0x4058, &[3, 10, 0, 3]);
        a.insert(10, raw);
    } else {
        put(&mut image, 0x4058, &[HIGH, 10, 1, 3]);
        for (id, r) in [(11, 0), (10, 1), (12, 2)] {
            let row = &raw[r * ROW..(r + 1) * ROW];
            let mut node = vec![0; if id == 10 { 0xd30 } else { 0xd20 }];
            node[..128].copy_from_slice(&row[176..]);
            node[0x580..0x630].copy_from_slice(&row[..176]);
            half(&mut node, 0xd1a, 1);
            if id == 10 {
                put(&mut node, 0xd20, &[11, 12]);
            } else {
                put(&mut node, 0xd10, &[10]);
                half(&mut node, 0xd18, (id - 11) as u16);
            }
            a.insert(id, node);
        }
    }
    let mut groups = vec![0; 80];
    put(&mut groups, 0, &map(4, 30, 2));
    groups[32] = 1;
    let mut pairs = vec![0; 128];
    put(&mut pairs, 0, &map(16, 50, 2));
    put(&mut pairs, 32, &map(16, 51, 1));
    let mut balance = vec![0; 64];
    balance[..20].fill(13);
    balance[32..52].fill(14);
    put(&mut balance, 24, &[998]);
    put(&mut balance, 56, &[999]);
    for (flag, id, record, offset, at, size) in [
        (2, 20, groups, 8, 0x1c2, 0x1c8),
        (4, 30, pairs, 0, 0x2ca, 0x2d0),
    ] {
        if mask & flag == 0 {
            a.insert(id, record);
        } else {
            let mut node = vec![0; size];
            node[offset..offset + record.len()].copy_from_slice(&record);
            half(&mut node, at, 2);
            a.insert(id, node);
        }
    }
    if mask & 8 == 0 {
        a.insert(40, balance);
    } else {
        let mut node = vec![0; 0x140];
        half(&mut node, 0x13e, 2);
        node[0x60..0x74].fill(13);
        node[0x74..0x88].fill(14);
        put(&mut node, 8, &[998, 999]);
        a.insert(40, node);
    }
    for (id, keys) in [(50, [[15; 20], [16; 20]].concat()), (51, vec![17; 20])] {
        if mask & 16 == 0 {
            a.insert(id, keys);
        } else {
            let mut node = vec![0; 0xe8];
            half(&mut node, 0xe6, (keys.len() / 20) as u16);
            node[8..8 + keys.len()].copy_from_slice(&keys);
            a.insert(id, node);
        }
    }
    (image, a)
}

fn slot39(image: &[u8], a: &Store) -> Node115RootReport {
    let inputs = a.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    Node115RootReport::from_compact_exchange_with_allocations(image, 41, &inputs).unwrap()
}

#[test]
fn all_five_tree_layouts_mix_with_ring_arms() {
    let (image, a) = tracker_image(0);
    let reference = slot39(&image, &a);
    let root = reference.compute_state_root().unwrap();
    for mask in 1..32 {
        let (image, a) = tracker_image(mask);
        let report = slot39(&image, &a);
        assert_eq!(outer(&report), outer(&reference));
        assert_eq!(report.compute_state_root().unwrap(), root, "mask {mask:#x}");
    }
}

#[test]
fn every_tree_allocation_must_be_present_distinct_and_complete() {
    let (image, a) = tracker_image(31);
    let reject = |a: &Store| {
        let report = slot39(&image, a);
        assert!(report.slots().nth(39).unwrap().capture.is_none());
        assert_eq!(report.missing_slots().count(), 1);
        assert!(report.compute_state_root().is_err());
    };
    assert!(slot39(&image, &a).compute_state_root().is_ok());
    for id in a.keys() {
        let mut bad = a.clone();
        bad.remove(id);
        reject(&bad);
        let mut bad = a.clone();
        bad.get_mut(id).unwrap().pop();
        reject(&bad);
    }
    // False parent, wrong separator, repeated child, cycle, zero length,
    // overfull leaf, alias between owned sets, duplicate address and balance.
    for (id, at, val) in [
        (11, 0xd10, 12),
        (12, 0xd18, 0),
        (10, 0xd28, 11),
        (10, 0xd20, 10),
        (20, 0x1c2, 0),
        (30, 0x2ca, 12),
        (30, 40, 50),
    ] {
        let mut bad = a.clone();
        half(bad.get_mut(&id).unwrap(), at, val);
        reject(&bad);
    }
    for (id, at, byte) in [(50, 28, 15), (40, 0x74, 13)] {
        let mut bad = a.clone();
        bad.get_mut(&id).unwrap()[at..at + 20].fill(byte);
        reject(&bad);
    }
}
