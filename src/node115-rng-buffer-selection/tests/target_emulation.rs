//! Target-derived vectors for node #115 (SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Every row of `target_emulation.tsv` was produced by `tools/x86_115.py` interpreting the
//! authenticated bytes of the draw window `0x150139d..0x1501409`, the complete reseed helper
//! FDE `0x5bb9850..0x5bb99ad` and the complete seed initializer FDE `0x5bb99e0..0x5bb9a51`
//! (`research/work-items/RE-001-node115-rng-reseed-emulation/verify.py` re-derives the file).
//! The entropy seed, refill output and initial buffer/key are the deterministic fixtures the
//! emulation's provider hooks used; they are boundary data, never RNG output.

use node115_rng_buffer_selection::{EntropyOutcome, RefillOutput, State, Step, begin};

const VECTORS: &str = include_str!("target_emulation.tsv");
const ROWS: usize = 127;

fn key0(p: u8) -> [u8; 48] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(p))
}

fn buffer0(p: u8) -> [u32; 64] {
    std::array::from_fn(|i| {
        u32::from(p)
            .wrapping_mul(0x9e37_79b1)
            .wrapping_add((i as u32).wrapping_mul(0x0100_0193))
    })
}

fn seed(p: u8) -> [u8; 32] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(p).wrapping_add(1))
}

fn refill_key(p: u8) -> [u8; 48] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(p).wrapping_add(0x40))
}

fn refill_words(p: u8) -> [u32; 64] {
    std::array::from_fn(|i| {
        (u32::from(p) ^ 0xa5a5_a5a5).wrapping_add((i as u32).wrapping_mul(0x0101_0101))
    })
}

fn key(label: &str, p: u8) -> [u8; 48] {
    match label {
        "initial" => key0(p),
        "refill" => refill_key(p),
        "seed" => {
            let mut bytes = [0; 48];
            bytes[..32].copy_from_slice(&seed(p));
            bytes
        }
        hex => std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()),
    }
}

/// Run one row through the safe API and return every mismatch against the target-derived columns.
fn replay(row: &[&str]) -> Vec<String> {
    let number = |at: usize| row[at].parse::<u64>().unwrap();
    let signed = |at: usize| row[at].parse::<i64>().unwrap();
    let p = row[6].parse::<u8>().unwrap();
    let entropy = row[7];
    let mut state = State {
        cursor: number(1),
        remaining: signed(2),
        base_budget: signed(3),
        observed_epoch: number(4),
        key_state: key0(p),
        buffer: buffer0(p),
    };
    let output = || RefillOutput {
        key_state: refill_key(p),
        words: refill_words(p),
    };
    let mut at_refill = None;
    let (kind, word) = match begin(&mut state, number(5)) {
        Step::Word(word) => ("word", Some(word)),
        Step::Refill(request) => {
            let s = request.state();
            at_refill = Some((s.remaining, s.observed_epoch, s.key_state));
            ("refill", Some(request.complete(output())))
        }
        // The allocation-failure arm aborts in the target before any state write; the safe API
        // has no resume for it, so the pending request is dropped without effects.
        Step::Entropy(_) if entropy.starts_with("allocfail") => ("alloc-abort", None),
        Step::Entropy(request) => {
            let outcome = if entropy == "ok" {
                EntropyOutcome::Seed(seed(p))
            } else {
                EntropyOutcome::Unavailable
            };
            match request.resume(outcome) {
                Ok(request) => {
                    let s = request.state();
                    at_refill = Some((s.remaining, s.observed_epoch, s.key_state));
                    ("reseed", Some(request.complete(output())))
                }
                Err(_) => ("overflow", None),
            }
        }
    };
    let mut wrong = Vec::new();
    let mut check = |field: &str, got: String, want: String| {
        if got != want {
            wrong.push(format!("{}: {field} {got} != target {want}", row[0]));
        }
    };
    check("kind", kind.into(), row[10].into());
    check(
        "word",
        word.map_or("-".into(), |w| format!("{w:08x}")),
        row[11].into(),
    );
    check("cursor", state.cursor.to_string(), row[12].into());
    check("remaining", state.remaining.to_string(), row[13].into());
    check("base", state.base_budget.to_string(), row[14].into());
    check("epoch", state.observed_epoch.to_string(), row[15].into());
    check(
        "key",
        format!("{:02x?}", state.key_state),
        format!("{:02x?}", key(row[16], p)),
    );
    let buffer = match row[17] {
        "initial" => buffer0(p),
        "refill" => refill_words(p),
        other => panic!("unknown buffer label {other}"),
    };
    check(
        "buffer",
        format!("{:x?}", state.buffer),
        format!("{buffer:x?}"),
    );
    let refill = at_refill.map_or(["-".into(), "-".into(), "-".into()], |(r, e, k)| {
        [r.to_string(), e.to_string(), format!("{k:02x?}")]
    });
    let want_key = if row[20] == "-" {
        "-".into()
    } else {
        format!("{:02x?}", key(row[20], p))
    };
    check("refill remaining", refill[0].clone(), row[18].into());
    check("refill epoch", refill[1].clone(), row[19].into());
    check("refill key", refill[2].clone(), want_key);
    wrong
}

#[test]
fn safe_policy_matches_every_emulated_node115_row() {
    let rows: Vec<Vec<&str>> = VECTORS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').collect())
        .collect();
    assert_eq!(rows.len(), ROWS, "truncated or extended vector file");
    assert!(
        rows.iter().all(|row| row.len() == 22),
        "malformed vector row"
    );
    let wrong: Vec<String> = rows.iter().flat_map(|row| replay(row)).collect();
    assert!(
        wrong.is_empty(),
        "{} mismatches:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn corrupted_target_rows_are_rejected() {
    // Negative controls: each edit of one target-derived column must be detected by the replay.
    let row: Vec<&str> = VECTORS
        .lines()
        .find(|line| line.starts_with("reseed-b-9223372036854775808-ok\t"))
        .unwrap()
        .split('\t')
        .collect();
    assert!(replay(&row).is_empty());
    for (column, value) in [
        (10, "reseed"),
        (13, "0"),
        (15, "81985529216486895"),
        (16, "initial"),
        (17, "refill"),
    ] {
        let mut corrupted = row.clone();
        corrupted[column] = value;
        assert!(
            !replay(&corrupted).is_empty(),
            "column {column} corruption accepted"
        );
    }
}
