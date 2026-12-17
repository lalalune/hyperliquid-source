//! Vectors from the machine replay of node #115 (SHA-256 a6e2897c...5301):
//! the block [0x2d31338, call) of 0x2d30eb0, which stores the time, counts,
//! derives the minute limit and calls either 0x2d32af0 or 0x24b96e0. Producer
//! and evidence: research/work-items/RE-004-node115-spot-quantity-advance-replay.

use node115_spot_scalar_conversions::{SideTwoAction, advance_side_two};

const VECTORS: &str = include_str!("advance_vectors.tsv");

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

fn pattern(index: usize) -> ([u8; 104], [u8; 12], [u8; 20]) {
    let mut value = [0; 104];
    for (j, byte) in value.iter_mut().enumerate() {
        *byte = (index * 7 + 3 * j + 0x21) as u8;
    }
    let mut time = [0; 12];
    for (j, byte) in time.iter_mut().enumerate() {
        *byte = (index * 5 + j + 0x40) as u8;
    }
    let mut account = [0; 20];
    for (j, byte) in account.iter_mut().enumerate() {
        *byte = (index * 11 + j + 0x80) as u8;
    }
    (value, time, account)
}

/// Replays row `index`; `Err` names the first disagreement.
fn check(index: usize, line: &str) -> Result<(), String> {
    let f: Vec<&str> = line.split('\t').collect();
    let (mut value, time, account) = pattern(index);
    for (offset, word) in [(8, f[0]), (16, f[1]), (48, f[2]), (64, f[3])] {
        value[offset..offset + 8].copy_from_slice(&hex(word).to_le_bytes());
    }
    let key = hex(f[4]);
    let mut expected = value;
    expected[64..72].copy_from_slice(&hex(f[6]).to_le_bytes());
    expected[72..84].copy_from_slice(&time);
    let action = advance_side_two(&mut value, key, time, account);
    let want = match f[5] {
        "S" => SideTwoAction::Signal((1 << 63) + 2),
        _ => {
            let mut entry = [0; 40];
            entry[..8].copy_from_slice(&key.to_le_bytes());
            entry[8..20].copy_from_slice(&time);
            entry[20..].copy_from_slice(&account);
            SideTwoAction::Queue(entry)
        }
    };
    if action != want {
        return Err(format!("action {action:?}"));
    }
    if value != expected {
        return Err("stored value differs".into());
    }
    Ok(())
}

fn rows() -> impl Iterator<Item = (usize, &'static str)> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#'))
        .skip(1)
        .enumerate()
}

#[test]
fn advance_matches_machine_replay() {
    let mut kinds = [0; 2];
    for (index, line) in rows() {
        check(index, line).unwrap_or_else(|e| panic!("row {index}: {e}\n{line}"));
        kinds[usize::from(line.contains("\tQ\t"))] += 1;
    }
    assert_eq!(kinds[0] + kinds[1], 2048);
    assert!(kinds.iter().all(|&n| n > 0), "{kinds:?}");
}

#[test]
fn perturbed_rows_are_rejected() {
    for (index, line) in rows() {
        let mut f: Vec<String> = line.split('\t').map(str::to_string).collect();
        let kind = if f[5] == "S" { "Q" } else { "S" };
        f[5] = kind.to_string();
        assert!(check(index, &f.join("\t")).is_err(), "row {index} kind");
        f[5] = if kind == "S" { "Q" } else { "S" }.to_string();
        f[6] = format!("{:x}", hex(&f[6]) ^ 1);
        assert!(check(index, &f.join("\t")).is_err(), "row {index} count");
    }
}
