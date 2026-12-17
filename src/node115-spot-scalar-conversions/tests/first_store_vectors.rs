//! Vectors from the machine replay of node #115 (SHA-256 a6e2897c...5301):
//! the spot quantity removal 0x2d2d020 from its entry with nothing stubbed
//! but the allocator and libc, so the first store 0x2d2f510, its account
//! entry 0x2db1cb0 and the second store all run from their own bytes.
//! Producer and evidence:
//! research/work-items/RE-004-node115-spot-quantity-first-store-replay/verify.py.

use node115_spot_scalar_conversions::{
    SideOneAccounts, SideOneStore, SideTwoAccounts, SideTwoStore, SpotRemoval, remove_spot_quantity,
};

const VECTORS: &str = include_str!("first_store_vectors.tsv");

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

/// Side one: byte j is (5k + 11j + (k >> 7)) mod 256; byte 8 is the niche.
fn value_one(key: u64, niche: u8) -> [u8; 88] {
    let mut raw = [0; 88];
    for (j, byte) in raw.iter_mut().enumerate() {
        *byte = key
            .wrapping_mul(5)
            .wrapping_add(11 * j as u64)
            .wrapping_add(key >> 7) as u8;
    }
    raw[8] = niche;
    raw
}

/// Side two: byte j is (7k + 13j + (k >> 9)) mod 256; byte 34 is the niche.
fn value_two(key: u64, niche: u8) -> [u8; 104] {
    let mut raw = [0; 104];
    for (j, byte) in raw.iter_mut().enumerate() {
        *byte = key
            .wrapping_mul(7)
            .wrapping_add(13 * j as u64)
            .wrapping_add(key >> 9) as u8;
    }
    raw[34] = niche;
    raw
}

fn account(id: u32) -> [u8; 20] {
    let mut raw = [0x11; 20];
    raw[..3].copy_from_slice(&[0xc0, 0xff, 0xee]);
    raw[12..16].copy_from_slice(&id.to_be_bytes());
    for j in 0..4 {
        raw[16 + j] = (id as usize * 7 + j) as u8;
    }
    raw
}

fn niche(key: u64) -> u8 {
    (key >> 1 & 1) as u8
}

/// The target's store in one side: kind and (key, niche) rows.
type Target = Option<(char, Vec<(u64, u8)>)>;

/// Columns: account map shape, ids, store shape, count/base/step, absent.
fn parse_side(f: &[&str]) -> (char, Vec<u32>, Target) {
    let ids = if f[1] == "-" {
        Vec::new()
    } else {
        f[1].split(',').map(|t| hex(t) as u32).collect()
    };
    let store = (f[2] != "-").then(|| {
        let keys: Vec<&str> = f[3].split('/').collect();
        let (n, base, step) = (keys[0].parse::<u64>().unwrap(), hex(keys[1]), hex(keys[2]));
        let absent: Option<u64> = (f[4] != "-").then(|| f[4].parse().unwrap());
        let rows = (0..n)
            .map(|i| {
                let k = base + step * i;
                (k, if Some(i) == absent { 2 } else { niche(k) })
            })
            .collect();
        (f[2].chars().next().unwrap(), rows)
    });
    (f[0].chars().next().unwrap(), ids, store)
}

fn side_one(kind: char, ids: &[u32], target: u32, store: &Target) -> SideOneAccounts {
    let make = |id: u32| match store {
        Some((k, rows)) if id == target => {
            let rows = rows.iter().map(|&(key, n)| (key, value_one(key, n)));
            if *k == 'r' {
                SideOneStore::Ring(rows.collect())
            } else {
                SideOneStore::Tree(rows.collect())
            }
        }
        _ => SideOneStore::Ring(
            (0..(id + 1) % 3)
                .map(|j| u64::from(id) * 0x1000 + 0x801 + u64::from(j))
                .map(|key| (key, value_one(key, niche(key))))
                .collect(),
        ),
    };
    let rows = ids.iter().map(|&id| (account(id), make(id)));
    if kind == 'r' {
        SideOneAccounts::Ring(rows.collect())
    } else {
        SideOneAccounts::Tree(rows.collect())
    }
}

fn side_two(kind: char, ids: &[u32], target: u32, store: &Target) -> SideTwoAccounts {
    let make = |id: u32| match store {
        Some((k, rows)) if id == target => {
            let rows = rows.iter().map(|&(key, n)| (key, value_two(key, n)));
            if *k == 'r' {
                SideTwoStore::Ring(rows.collect())
            } else {
                SideTwoStore::Tree(rows.collect())
            }
        }
        _ => SideTwoStore::Ring(
            (0..id % 3)
                .map(|j| u64::from(id) * 0x1000 + 1 + u64::from(j))
                .map(|key| (key, value_two(key, niche(key))))
                .collect(),
        ),
    };
    let rows = ids.iter().map(|&id| (account(id), make(id)));
    if kind == 'r' {
        SideTwoAccounts::Ring(rows.collect())
    } else {
        SideTwoAccounts::Tree(rows.collect())
    }
}

/// Per account in order: id, store kind and (key, value bytes) entries.
type State = (char, Vec<(u32, char, Vec<(u64, Vec<u8>)>)>);

fn row(
    acct: &[u8; 20],
    kind: char,
    entries: Vec<(u64, Vec<u8>)>,
) -> (u32, char, Vec<(u64, Vec<u8>)>) {
    let id = u32::from_be_bytes(acct[12..16].try_into().unwrap());
    assert_eq!(*acct, account(id));
    (id, kind, entries)
}

fn state_one(map: &SideOneAccounts) -> State {
    let store = |acct: &[u8; 20], s: &SideOneStore| match s {
        SideOneStore::Ring(r) => row(acct, 'r', r.iter().map(|(k, v)| (*k, v.to_vec())).collect()),
        SideOneStore::Tree(t) => row(acct, 't', t.iter().map(|(k, v)| (*k, v.to_vec())).collect()),
    };
    match map {
        SideOneAccounts::Ring(rows) => ('r', rows.iter().map(|(a, s)| store(a, s)).collect()),
        SideOneAccounts::Tree(tree) => ('t', tree.iter().map(|(a, s)| store(a, s)).collect()),
    }
}

fn state_two(map: &SideTwoAccounts) -> State {
    let store = |acct: &[u8; 20], s: &SideTwoStore| match s {
        SideTwoStore::Ring(r) => row(acct, 'r', r.iter().map(|(k, v)| (*k, v.to_vec())).collect()),
        SideTwoStore::Tree(t) => row(acct, 't', t.iter().map(|(k, v)| (*k, v.to_vec())).collect()),
    };
    match map {
        SideTwoAccounts::Ring(rows) => ('r', rows.iter().map(|(a, s)| store(a, s)).collect()),
        SideTwoAccounts::Tree(tree) => ('t', tree.iter().map(|(a, s)| store(a, s)).collect()),
    }
}

/// Summary and FNV-1a 64 digest of one side, as verify.py final_text() writes them.
fn final_text((kind, rows): &State, target: u32, held: bool) -> (String, String) {
    let tail = match rows.iter().find(|r| r.0 == target) {
        Some((_, k, entries)) => format!("{k}{}", entries.len()),
        None if held => "gone".to_string(),
        None => "-".to_string(),
    };
    let mut bytes = vec![*kind as u8];
    for (id, kind, entries) in rows {
        bytes.extend_from_slice(&account(*id));
        bytes.push(*kind as u8);
        bytes.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        for (key, raw) in entries {
            bytes.extend_from_slice(&key.to_le_bytes());
            bytes.extend_from_slice(raw);
        }
    }
    let digest = bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    (
        format!("{kind}/{}/{tail}", rows.len()),
        format!("{digest:016x}"),
    )
}

/// Replays one vector; `Err` names the first disagreement.
fn check(line: &str) -> Result<&str, String> {
    let f: Vec<&str> = line.split('\t').collect();
    let (target, key) = (hex(f[10]) as u32, hex(f[11]));
    let (kind1, ids1, store1) = parse_side(&f[0..5]);
    let (kind2, ids2, store2) = parse_side(&f[5..10]);
    let mut one = side_one(kind1, &ids1, target, &store1);
    let mut two = side_two(kind2, &ids2, target, &store2);
    let got = remove_spot_quantity(&mut one, &mut two, account(target), key);
    let final1 = final_text(&state_one(&one), target, ids1.contains(&target));
    let final2 = final_text(&state_two(&two), target, ids2.contains(&target));
    let row = |store: &Target| -> Result<(u64, u8), String> {
        let rows = &store
            .as_ref()
            .ok_or("the side does not hold the account")?
            .1;
        rows.iter()
            .find(|r| r.0 == key)
            .copied()
            .ok_or_else(|| "the store lacks the key".to_string())
    };
    match (f[12], &got) {
        ("err", Err(212)) => {}
        ("one", Ok(SpotRemoval::SideOne(value))) => {
            let (k, n) = row(&store1)?;
            if *value != value_one(k, n) {
                return Err("side-one value differs".into());
            }
        }
        ("two", Ok(SpotRemoval::SideTwo(removed))) => {
            let (k, n) = row(&store2)?;
            if removed.value != value_two(k, n) {
                return Err("side-two value differs".into());
            }
            if removed.cleanup_account != final2.0.ends_with("/gone") {
                return Err(format!(
                    "cleanup {} but final {}",
                    removed.cleanup_account, final2.0
                ));
            }
        }
        (want, got) => return Err(format!("result {want} but model {got:?}")),
    }
    for (side, (summary, digest), (want_summary, want_digest)) in
        [(1, final1, (f[13], f[14])), (2, final2, (f[15], f[16]))]
    {
        if summary != want_summary {
            return Err(format!(
                "side {side} final {summary}, native {want_summary}"
            ));
        }
        if digest != want_digest {
            return Err(format!("side {side} final state digest differs"));
        }
    }
    Ok(f[12])
}

fn data() -> impl Iterator<Item = &'static str> {
    VECTORS.lines().filter(|l| !l.starts_with('#')).skip(1)
}

#[test]
fn spot_removal_matches_machine_replay() {
    let mut results = std::collections::BTreeMap::new();
    for (n, line) in data().enumerate() {
        let result = check(line).unwrap_or_else(|e| panic!("vector {n}: {e}\n{line}"));
        *results.entry(result).or_insert(0) += 1;
    }
    assert_eq!(results.get("one"), Some(&263), "{results:?}");
    assert_eq!(results.get("two"), Some(&465), "{results:?}");
    assert_eq!(results.get("err"), Some(&472), "{results:?}");
}

#[test]
fn corrupted_vectors_are_rejected() {
    // Changing the native result or one digit of either final digest must fail.
    let (mut rejected, mut total) = (0, 0);
    for (n, line) in data().enumerate() {
        let mut f: Vec<String> = line.split('\t').map(str::to_string).collect();
        match n % 3 {
            0 => f[12] = if f[12] == "err" { "one" } else { "err" }.to_string(),
            k => {
                let column = if k == 1 { 14 } else { 16 };
                let mut raw = f[column].clone().into_bytes();
                raw[15] = if raw[15] == b'0' { b'1' } else { b'0' };
                f[column] = String::from_utf8(raw).unwrap();
            }
        }
        total += 1;
        rejected += usize::from(check(&f.join("\t")).is_err());
    }
    assert_eq!(rejected, total);
}
