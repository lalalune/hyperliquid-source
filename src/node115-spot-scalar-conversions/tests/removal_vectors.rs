//! Vectors from the machine replay of node #115 (SHA-256 a6e2897c...5301):
//! the side-two removal 0x2d2d020 from its entry, with the account and
//! quantity VecDeque searches, VecDeque removals, B-tree removals and
//! rebalancing, and the demotion collectors run from their own bytes.
//! Producer and evidence:
//! research/work-items/RE-004-node115-spot-quantity-removal-replay/verify.py.

use node115_spot_scalar_conversions::{SideTwoAccounts, SideTwoStore};

const VECTORS: &str = include_str!("removal_vectors.tsv");

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

/// Byte j is (7k + 13j + (k >> 9)) mod 256; byte 34 is the niche.
fn value(key: u64, niche: u8) -> [u8; 104] {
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

fn entry(key: u64) -> (u64, [u8; 104]) {
    (key, value(key, (key >> 1 & 1) as u8))
}

type Entries = Vec<(u64, [u8; 104])>;

/// Outer kind and, per account in order, (id, store kind, entries).
fn state(accounts: &SideTwoAccounts) -> (char, Vec<(u32, char, Entries)>) {
    let store = |s: &SideTwoStore| match s {
        SideTwoStore::Ring(ring) => ('r', ring.iter().copied().collect()),
        SideTwoStore::Tree(tree) => ('t', tree.iter().map(|(k, v)| (*k, *v)).collect()),
    };
    let row = |acct: &[u8; 20], s: &SideTwoStore| {
        let (kind, entries) = store(s);
        let id = u32::from_be_bytes(acct[12..16].try_into().unwrap());
        assert_eq!(*acct, account(id));
        (id, kind, entries)
    };
    match accounts {
        SideTwoAccounts::Ring(rows) => ('r', rows.iter().map(|(a, s)| row(a, s)).collect()),
        SideTwoAccounts::Tree(tree) => ('t', tree.iter().map(|(a, s)| row(a, s)).collect()),
    }
}

/// FNV-1a 64 of the logical state, as verify.py digest() computes it.
fn digest(kind: char, rows: &[(u32, char, Entries)]) -> u64 {
    let mut bytes = vec![kind as u8];
    for (id, kind, entries) in rows {
        bytes.extend_from_slice(&account(*id));
        bytes.push(*kind as u8);
        bytes.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        for (key, raw) in entries {
            bytes.extend_from_slice(&key.to_le_bytes());
            bytes.extend_from_slice(raw);
        }
    }
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Replays one vector; `Err` names the first disagreement.
fn check(line: &str) -> Result<&str, String> {
    let f: Vec<&str> = line.split('\t').collect();
    let ids: Vec<u32> = f[1].split(',').map(|t| hex(t) as u32).collect();
    let target = hex(f[2]) as u32;
    let keys: Vec<&str> = f[4].split('/').collect();
    let (n, base, step) = (keys[0].parse::<u64>().unwrap(), hex(keys[1]), hex(keys[2]));
    let absent: Option<u64> = (f[5] != "-").then(|| f[5].parse().unwrap());
    let key = hex(f[6]);
    let quantities: Entries = (0..n)
        .map(|i| {
            let k = base + step * i;
            (k, value(k, if Some(i) == absent { 2 } else { (k >> 1 & 1) as u8 }))
        })
        .collect();
    let store = |id: u32| {
        if id != target {
            let keys = (0..id % 3).map(|j| u64::from(id) * 0x1000 + 1 + u64::from(j));
            SideTwoStore::Ring(keys.map(entry).collect())
        } else if f[3].starts_with('r') {
            SideTwoStore::Ring(quantities.iter().copied().collect())
        } else {
            SideTwoStore::Tree(quantities.iter().copied().collect())
        }
    };
    let rows = ids.iter().map(|&id| (account(id), store(id)));
    let mut accounts = if f[0].starts_with('r') {
        SideTwoAccounts::Ring(rows.collect())
    } else {
        SideTwoAccounts::Tree(rows.collect())
    };
    let got = accounts.remove_quantity(account(target), key);
    let (kind, after) = state(&accounts);
    let place = after.iter().find(|row| row.0 == target);
    let tail = match place {
        Some((_, k, entries)) => format!("{k}{}", entries.len()),
        None if ids.contains(&target) => "gone".to_string(),
        None => "-".to_string(),
    };
    match (f[7], &got) {
        ("err", Err(212)) => {}
        ("ok", Ok(removed)) => {
            let want = quantities.iter().find(|(k, _)| *k == key).ok_or("ok without the key")?;
            if removed.value != want.1 {
                return Err("removed value differs".into());
            }
            if removed.cleanup_account != (tail == "gone") {
                return Err(format!("cleanup {} but final {tail}", removed.cleanup_account));
            }
        }
        (want, got) => return Err(format!("result {want} but model {got:?}")),
    }
    let summary = format!("{kind}/{}/{tail}", after.len());
    if summary != f[8] {
        return Err(format!("final {summary}, native {}", f[8]));
    }
    if format!("{:016x}", digest(kind, &after)) != f[9] {
        return Err("final state digest differs".into());
    }
    Ok(f[7])
}

fn data() -> impl Iterator<Item = &'static str> {
    VECTORS.lines().filter(|l| !l.starts_with('#')).skip(1)
}

#[test]
fn removal_matches_machine_replay() {
    let mut results = std::collections::BTreeMap::new();
    for (n, line) in data().enumerate() {
        let result = check(line).unwrap_or_else(|e| panic!("vector {n}: {e}\n{line}"));
        *results.entry(result).or_insert(0) += 1;
    }
    assert_eq!(results.get("ok"), Some(&1138), "{results:?}");
    assert_eq!(results.get("err"), Some(&263), "{results:?}");
}

#[test]
fn corrupted_removals_are_rejected() {
    // Flipping the native result or one digit of the final digest must fail.
    let mut rejected = 0;
    let mut total = 0;
    for (n, line) in data().enumerate() {
        let mut f: Vec<String> = line.split('\t').map(str::to_string).collect();
        if n % 2 == 0 {
            f[7] = if f[7] == "ok" { "err" } else { "ok" }.to_string();
        } else {
            let mut raw = f[9].clone().into_bytes();
            raw[15] = if raw[15] == b'0' { b'1' } else { b'0' };
            f[9] = String::from_utf8(raw).unwrap();
        }
        total += 1;
        rejected += usize::from(check(&f.join("\t")).is_err());
    }
    assert_eq!(rejected, total);
}
