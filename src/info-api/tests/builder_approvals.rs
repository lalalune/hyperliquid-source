//! Synthetic #115 reader images. No pointers are dereferenced.
use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::position::CallerStop::{AccountIndex, ContextSnapshot};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

const STATE: u64 = 0x10000;
const TABLE: usize = 0x13f8;
const ROWS: u64 = 0x20000;
const CTRL: u64 = 0x30000;
const RING: u64 = 0x40000;
const ROOT: u64 = 0x50000;
const USER: [u8; 20] = [0x11; 20];
const OTHER: [u8; 20] = [0x22; 20];
const WRAPPED: [u8; 20] = [0x33; 20];
const MISS: [u8; 20] = [0x44; 20];

fn set(buf: &mut [u8], at: usize, n: u64) {
    buf[at..at + 8].copy_from_slice(&n.to_le_bytes());
}

fn addr(n: u8) -> [u8; 20] {
    let mut key = [0; 20];
    key[19] = n;
    key
}

fn fee(n: u8) -> u64 {
    match n {
        0 => 1,
        1 => 99,
        2 => 100,
        3 => 9999,
        4 => 10000,
        5 => u64::MAX,
        _ => n as u64 * 97,
    }
}

type Image = BTreeMap<u64, Vec<u8>>;

fn reader() -> Vec<u8> {
    let mut bytes = vec![0; 0xb08];
    set(&mut bytes, 0xb00, STATE);
    bytes
}

fn owner_table(count: usize) -> Image {
    let mut table = vec![0; TABLE + 72];
    set(&mut table, TABLE + 8, ROWS);
    set(&mut table, TABLE + 16, count as u64);
    let mut rows = vec![0; 256 * count];
    for (row, key) in rows.chunks_exact_mut(256).zip([USER, OTHER, WRAPPED]) {
        row[232..252].copy_from_slice(&key);
    }
    let mut image = Image::new();
    if count == 3 {
        set(&mut table, TABLE + 24, CTRL);
        set(&mut table, TABLE + 32, 15);
        table[TABLE + 56..TABLE + 72]
            .copy_from_slice(&std::array::from_fn::<_, 16, _>(|i| i as u8));
        // 0x2eeae6d..0x2eeaff7 gives tags 94, 3, 90 and starts 15, 14, 15.
        // Third record wraps onto bucket zero. Replicated lanes start at +16.
        let mut lanes = vec![0xff; 32];
        for (slot, tag, index) in [(15, 94, 0), (14, 3, 1), (0, 90, 2)] {
            lanes[slot] = tag;
            lanes[slot + 16] = tag;
            image.insert(
                CTRL - (slot as u64 + 1) * 8,
                u64::to_le_bytes(index).to_vec(),
            );
        }
        image.insert(CTRL, lanes);
    }
    image.insert(STATE, table);
    image.insert(ROWS, rows);
    image
}

fn compact(image: &mut Image, index: usize, count: u8, head: usize) {
    let ptr = RING + index as u64 * 1024;
    let row = &mut image.get_mut(&ROWS).unwrap()[index * 256 + 128..];
    set(row, 0, 16);
    set(row, 8, ptr);
    set(row, 16, head as u64);
    set(row, 24, count as u64);
    let mut data = vec![0xa5; 16 * 32];
    for i in 0..count {
        let start = ((head + i as usize) % 16) * 32;
        data[start..start + 20].copy_from_slice(&addr(i));
        set(&mut data, start + 24, fee(i).saturating_add(index as u64));
    }
    image.insert(ptr, data);
}

fn node(keys: impl Iterator<Item = u8>, parent: u64, edge: u16) -> Vec<u8> {
    let mut node = vec![0; 0x140];
    set(&mut node, 0, parent);
    node[0x13c..0x13e].copy_from_slice(&edge.to_le_bytes());
    for (i, key) in keys.enumerate() {
        set(&mut node, 8 + i * 8, fee(key));
        node[96 + i * 20..116 + i * 20].copy_from_slice(&addr(key));
        node[0x13e] += 1;
    }
    node
}

fn tree() -> Image {
    // Five leaves of seven keys and four internal separators.
    let mut image = owner_table(1);
    let row = image.get_mut(&ROWS).unwrap();
    set(row, 128, 1 << 63);
    set(row, 136, ROOT);
    set(row, 144, 1);
    set(row, 152, 39);
    let mut root = node([7, 15, 23, 31].into_iter(), 0, 0);
    for i in 0..5 {
        let child = ROOT + (i as u64 + 1) * 1024;
        root.extend(child.to_le_bytes());
        image.insert(child, node(i * 8..i * 8 + 7, ROOT, i as u16));
    }
    image.insert(ROOT, root);
    image
}

fn snapshot() -> InfoStateSnapshot {
    InfoStateSnapshot::new(ChainName::Local, 0, 0)
}

fn request(server: &mut InfoApiServer, user: [u8; 20], builder: Option<u8>) -> String {
    let who = format!("{:02x}", user[0]).repeat(20);
    let json = match builder {
        Some(i) => format!(r#"{{"type":"maxBuilderFee","user":"0x{who}","builder":"0x{i:040x}"}}"#),
        None => format!(r#"{{"type":"approvedBuilders","user":"0x{who}"}}"#),
    };
    let response = server.handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), json.as_bytes(), 0.0);
    assert_eq!(response.status, 200);
    assert_eq!(server.active_snapshot_readers(), 0);
    response.body
}

fn list(count: u8) -> String {
    let keys: Vec<_> = (0..count).map(|i| format!(r#""0x{i:040x}""#)).collect();
    format!("[{}]", keys.join(","))
}

#[test]
fn compact_read_covers_all_heads_and_the_native_eleventh_key() {
    for head in 0..16 {
        for count in 0..=11 {
            let mut image = owner_table(1);
            compact(&mut image, 0, count, head);
            let mut snap = snapshot();
            snap.load_builder_approvals(&reader(), [USER, USER, OTHER], |p| {
                image.get(&p).map(Vec::as_slice)
            })
            .unwrap();
            let mut api = InfoApiServer::new(snap);
            assert_eq!(request(&mut api, USER, None), list(count));
            assert_eq!(request(&mut api, OTHER, None), "[]");
            for i in 0..count {
                assert_eq!(request(&mut api, USER, Some(i)), fee(i).to_string());
            }
            assert_eq!(request(&mut api, USER, Some(count)), "0");
        }
    }
}

#[test]
fn three_distinct_owners_and_a_miss_use_the_256_byte_probe() {
    let mut image = owner_table(3);
    for i in 0..3 {
        compact(&mut image, i, i as u8 + 1, 15);
    }
    let mut snap = snapshot();
    snap.load_builder_approvals(&reader(), [WRAPPED, OTHER, USER, MISS], |p| {
        image.get(&p).map(Vec::as_slice)
    })
    .unwrap();
    assert_eq!(snap.approved_builders, [addr(0), addr(1), addr(2)]);
    let mut api = InfoApiServer::new(snap);
    for (i, owner) in [USER, OTHER, WRAPPED].into_iter().enumerate() {
        assert_eq!(request(&mut api, owner, None), list(i as u8 + 1));
        assert_eq!(request(&mut api, owner, Some(0)), (i + 1).to_string());
    }
    assert_eq!(request(&mut api, MISS, None), "[]");
    // A valid empty owner table resolves no row or control pointers.
    let empty = owner_table(0);
    api.snapshot
        .load_builder_approvals(&reader(), [USER], |p| empty.get(&p).map(Vec::as_slice))
        .unwrap();
    assert!(api.snapshot.approved_builders.is_empty());
    assert_eq!(request(&mut api, USER, None), "[]");
    assert_eq!(request(&mut api, WRAPPED, Some(0)), "0");
}

#[test]
fn tree_keys_and_fee_words_include_every_internal_separator() {
    let image = tree();
    let mut snap = snapshot();
    snap.load_builder_approvals(&reader(), [USER], |p| image.get(&p).map(Vec::as_slice))
        .unwrap();
    let mut api = InfoApiServer::new(snap);
    assert_eq!(request(&mut api, USER, None), list(39));
    for i in 0..39 {
        assert_eq!(request(&mut api, USER, Some(i)), fee(i).to_string());
    }
    assert_eq!(request(&mut api, USER, Some(39)), "0");
}

#[test]
fn malformed_reachable_data_never_publishes_partial_results() {
    let mut snap = snapshot();
    snap.approved_builders.push(addr(42));
    snap.max_builder_fees.insert((MISS, addr(42)), 123);
    let before = snap.clone();
    for fault in 0..16 {
        let mut image = if fault <= 6 { tree() } else { owner_table(3) };
        if fault > 6 {
            compact(&mut image, 0, 2, 15);
            compact(&mut image, 1, 2, 15);
        }
        let child = ROOT + 1024;
        let ring = RING + 1024;
        match fault {
            0 => set(image.get_mut(&ROWS).unwrap(), 152, 38),
            1 => set(image.get_mut(&ROWS).unwrap(), 152, 40),
            2 => set(image.get_mut(&ROWS).unwrap(), 144, 64),
            3 => set(image.get_mut(&child).unwrap(), 0, 0),
            4 => image.get_mut(&child).unwrap()[0x13c] = 1,
            5 => image.get_mut(&ROOT).unwrap()[0x13e] = 12,
            6 => image.get_mut(&ROOT).unwrap().truncate(0x147),
            7 => set(image.get_mut(&ROWS).unwrap(), 256 + 144, 16),
            8 => set(image.get_mut(&ROWS).unwrap(), 256 + 152, 17),
            9 => image.get_mut(&ring).unwrap().truncate(511),
            10 => image.get_mut(&ring).unwrap()[19] = 0,
            11 => image.get_mut(&ring).unwrap()[15 * 32 + 19] = 2,
            12 => set(image.get_mut(&(CTRL - 15 * 8)).unwrap(), 0, 3),
            13 => set(image.get_mut(&STATE).unwrap(), TABLE + 32, 14),
            14 => image.get_mut(&CTRL).unwrap().truncate(30),
            15 => set(image.get_mut(&ROWS).unwrap(), 256 + 136, 0),
            _ => unreachable!(),
        }
        let result = snap.load_builder_approvals(&reader(), [USER, OTHER], |p| {
            image.get(&p).map(Vec::as_slice)
        });
        assert!(
            matches!(result, Err(AccountIndex | ContextSnapshot)),
            "fault {fault} got {result:?}"
        );
        assert_eq!(snap.approved_builders, before.approved_builders);
        assert_eq!(snap.max_builder_fees, before.max_builder_fees);
    }
}
