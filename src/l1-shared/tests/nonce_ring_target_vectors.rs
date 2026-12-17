//! RE-010 #3914: node #115 target-emulated vectors for `nonce_set`.
//!
//! Every expected value below is an output of the original #115 bytes of the
//! admission check 0x4228080 or its wrapper 0x4228310, run by the offline
//! interpreter in research/work-items/RE-010-node115-nonce-ring-persistent-vectors
//! (`verify.py`). Set `L1_SHARED_NONCE_VECTORS` to another directory to run
//! that packet's corrupted-vector controls.

use l1_shared::nonce_set::{
    clock_to_unix_millis, has_expanded_window, NonceReject, NonceRing, EXPANDED_WINDOW_ADDRESSES,
};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Bytes the harness stores in every output word before a call.
const UNWRITTEN: u64 = 0x5eed_5eed_5eed_5eed;

fn vectors(name: &str) -> String {
    let dir = std::env::var_os("L1_SHARED_NONCE_VECTORS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../research/work-items/RE-010-node115-nonce-ring-persistent-vectors")
        });
    std::fs::read_to_string(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s, 16).unwrap()
}

/// The packet's strictly ascending ring generator.
fn ring_values(base: u64, step: u64, len: u64) -> Vec<u64> {
    (0..len)
        .map(|i| base + i * step + (i * 7919) % step)
        .collect()
}

fn fnv64(values: impl Iterator<Item = u64>) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for v in values {
        for b in v.to_le_bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

/// The 24-byte record 0x4228080 writes: tag and the words it defines.
fn record(result: Result<usize, NonceReject>) -> (u16, Option<u64>, Option<u64>) {
    match result {
        Ok(pos) => (0x1a2, Some(1), Some(pos as u64)),
        Err(e) => {
            let (w1, w2) = match e {
                NonceReject::BelowRingFloor { nonce, floor } => (Some(nonce), Some(floor)),
                NonceReject::AboveUpperBound { nonce, upper } => (Some(nonce), Some(upper)),
                NonceReject::BelowLowerBound { nonce, lower } => (Some(nonce), Some(lower)),
                NonceReject::Duplicate { nonce } => (Some(nonce), None),
                NonceReject::TooManyPendingNonces => (None, None),
            };
            (e.tag(), w1, w2)
        }
    }
}

/// Check level: words the model leaves undefined must be unwritten by the target.
fn check_agrees(got: (u16, Option<u64>, Option<u64>), want: (u16, u64, u64)) -> bool {
    got.0 == want.0 && got.1.unwrap_or(UNWRITTEN) == want.1 && got.2.unwrap_or(UNWRITTEN) == want.2
}

fn date_clock(date: u32, secs: u32, nanos: u32) -> u64 {
    clock_to_unix_millis((date as i32) >> 13, (date >> 4) & 0x1ff, secs, nanos)
}

#[test]
fn check_vectors_match_target_0x4228080() {
    let text = vectors("check.tsv");
    let (mut rows, mut mutants) = (0, [0usize; 6]);
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 21, "{line}");
        let year: i32 = f[1].parse().unwrap();
        let ordinal: u32 = f[2].parse().unwrap();
        let flags: u32 = f[3].parse().unwrap();
        let secs: u32 = f[4].parse().unwrap();
        let nanos: u32 = f[5].parse().unwrap();
        let (fa, fb) = (f[6] == "1", f[7] == "1");
        let len: u64 = f[10].parse().unwrap();
        let ring = NonceRing::from_deserialized(ring_values(hex(f[8]), hex(f[9]), len)).unwrap();
        let nonce = hex(f[13]);
        let pending: Option<BTreeSet<u64>> = match (f[14], f[17]) {
            ("none", _) => None,
            (_, "-") => Some(BTreeSet::new()),
            (_, keys) => Some(keys.split(',').map(hex).collect()),
        };
        let want = (
            u16::from_str_radix(f[18], 16).unwrap(),
            hex(f[19]),
            hex(f[20]),
        );
        // The target reads the packed chrono date word; its low four bits are ignored.
        let date = ((year << 13) as u32) | (ordinal << 4) | flags;
        let now = date_clock(date, secs, nanos);
        assert_eq!(now, clock_to_unix_millis(year, ordinal, secs, nanos));
        let got = record(ring.check(nonce, now, fa, fb, pending.as_ref()));
        assert!(
            check_agrees(got, want),
            "row {}: model {got:x?}, target {want:x?}",
            f[0]
        );
        // Each altered model must be refuted by at least one target row.
        let altered = [
            ring.check(nonce, now, !fa, fb, pending.as_ref()),
            ring.check(nonce, now, fa, !fb, pending.as_ref()),
            ring.check(nonce, now + 1, fa, fb, pending.as_ref()),
            ring.check(nonce, now.saturating_sub(1), fa, fb, pending.as_ref()),
            ring.check(nonce, now, fa, fb, None),
            ring.check(nonce, date_clock(date, secs, 0), fa, fb, pending.as_ref()),
        ];
        for (count, result) in mutants.iter_mut().zip(altered) {
            *count += usize::from(!check_agrees(record(result), want));
        }
        rows += 1;
    }
    assert_eq!(rows, 2000);
    println!("rows refuting each altered model: {mutants:?}");
    assert!(
        mutants.iter().all(|&n| n > 0),
        "undetected alteration: {mutants:?}"
    );
}

fn addresses() -> Vec<([u8; 20], String)> {
    vectors("addresses.tsv")
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            let bytes =
                std::array::from_fn(|i| u8::from_str_radix(&f[1][2 * i..2 * i + 2], 16).unwrap());
            (bytes, f[2].to_owned())
        })
        .collect()
}

#[test]
fn expanded_window_table_equals_the_target_constants() {
    let table = addresses();
    assert_eq!(table.len(), 99);
    let target: BTreeSet<[u8; 20]> = table[..19].iter().map(|(a, _)| *a).collect();
    let model: BTreeSet<[u8; 20]> = EXPANDED_WINDOW_ADDRESSES.iter().copied().collect();
    assert_eq!(target, model);
    for (address, source) in &table {
        let special = !(source.starts_with("normal") || source.starts_with("near-miss"));
        assert_eq!(has_expanded_window(address), special, "{source}");
    }
}

#[test]
fn persistent_sequences_match_target_0x4228310() {
    let table = addresses();
    let text = vectors("sequences.tsv");
    let mut ring = NonceRing::new();
    let (mut steps, mut restarts, mut trims, mut sequences) = (0, 0, 0, 0);
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 14, "{line}");
        match f[0] {
            "S" => {
                let len: u64 = f[5].parse().unwrap();
                ring =
                    NonceRing::from_deserialized(ring_values(hex(f[3]), hex(f[4]), len)).unwrap();
                sequences += 1;
            }
            // A restart re-lays out the target's memory; the model reloads its
            // logical contents through the deserialization invariant.
            "R" => {
                ring = NonceRing::from_deserialized(ring.iter().collect()).unwrap();
                restarts += 1;
            }
            "A" => {
                let at = format!("sequence {} step {}", f[1], f[2]);
                let signer = &table[f[3].parse::<usize>().unwrap()].0;
                let nonce = hex(f[4]);
                let now = date_clock(
                    u32::from_str_radix(f[5], 16).unwrap(),
                    f[6].parse().unwrap(),
                    f[7].parse().unwrap(),
                );
                let before = ring.len();
                let got = ring.admit(signer, nonce, now, None);
                let (tag, w1, w2) = (
                    u16::from_str_radix(f[8], 16).unwrap(),
                    hex(f[9]),
                    hex(f[10]),
                );
                match got {
                    // The wrapper writes only the success tag.
                    Ok(_) => assert_eq!((tag, w1, w2), (0x1a2, UNWRITTEN, UNWRITTEN), "{at}"),
                    // Failures copy the check's record; undefined words are stack residue.
                    Err(e) => {
                        let (t, m1, m2) = record(Err(e));
                        assert_eq!(t, tag, "{at}: model {e:?}");
                        assert!(m1.is_none_or(|w| w == w1), "{at}: word 1");
                        assert!(m2.is_none_or(|w| w == w2), "{at}: word 2");
                    }
                }
                assert_eq!(ring.len(), f[11].parse::<usize>().unwrap(), "{at}: length");
                let ends = ring
                    .iter()
                    .next()
                    .map(|first| format!("{first:x}/{:x}", ring.iter().last().unwrap()));
                assert_eq!(ends.as_deref().unwrap_or("-"), f[12], "{at}: ends");
                assert_eq!(fnv64(ring.iter()), hex(f[13]), "{at}: contents");
                trims += usize::from(got.is_ok() && ring.len() <= before);
                steps += 1;
            }
            other => panic!("row kind {other}"),
        }
    }
    println!(
        "sequences {sequences}, steps {steps}, restarts {restarts}, trimming successes {trims}"
    );
    assert_eq!((sequences, steps, restarts), (20, 2710, 12));
    assert!(trims > 0);
}
