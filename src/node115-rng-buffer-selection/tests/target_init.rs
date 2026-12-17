//! Target-derived vectors for node #115 (SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! `target_init.tsv` is a byte copy of
//! `research/work-items/RE-001-node115-thread-rng-init-emulation/rows.tsv`. That packet's
//! `verify.py` re-derives it by interpreting the thread_rng initializer `0x5bb9340` with its init
//! closure, the TLS prologue of `0x1501360`, the draw window and the reseed helper. Seeds and
//! refill output are the packet's deterministic hook fixtures: boundary data, never RNG output.
//! Rc counts, padding, tail and TLS columns describe the native box, not the logical `State`.

use node115_rng_buffer_selection::{EntropyOutcome, RefillOutput, State, Step, begin};

const VECTORS: &str = include_str!("target_init.tsv");
const ROWS: usize = 17;
const FAILURES: [&str; 5] = [
    "init-entropy-fail-2",
    "init-entropy-fail-80000002",
    "init-error-box-oom",
    "init-rcbox-oom",
    "first-draw-init-fails",
];
const REFILL: &str = "R+120/6/+10";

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

fn refill(p: u8) -> RefillOutput {
    RefillOutput {
        key_state: refill_key(p),
        words: refill_words(p),
    }
}

fn hex(bytes: impl Iterator<Item = u8>) -> String {
    bytes.map(|byte| format!("{byte:02x}")).collect()
}

fn key_label(key: &[u8; 48], p: u8) -> String {
    let mut seeded = [0; 48];
    seeded[..32].copy_from_slice(&seed(p));
    if *key == seeded {
        "seed".into()
    } else if *key == refill_key(p) {
        "refill".into()
    } else {
        hex(key.iter().copied())
    }
}

fn buffer_label(words: &[u32; 64], p: u8) -> String {
    if *words == [0; 64] {
        "zero".into()
    } else if *words == refill_words(p) {
        "refill".into()
    } else {
        hex(words.iter().flat_map(|word| word.to_le_bytes()))
    }
}

fn rows() -> Vec<Vec<&'static str>> {
    VECTORS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').collect())
        .collect()
}

/// Build the fresh state (and draw once for entry rows); return every mismatch against the
/// target-derived columns 8 end, 11 buffer, 12 cursor, 14 key, 15 base, 16 remaining, 17 epoch
/// and 21 providers. CPU detection (`D`) is outside the logical API and is not compared.
fn replay(row: &[&str]) -> Vec<String> {
    let p = u8::from_str_radix(row[2], 16).unwrap();
    let mut state = State::thread_rng(seed(p));
    let mut providers = vec!["E32z"];
    let end = match row[1] {
        "0x5bb9340" => "return(fs-0x4a8)".to_string(),
        "0x1501360" => {
            let word = match begin(&mut state, row[7].parse().unwrap()) {
                Step::Word(word) => word,
                Step::Refill(request) => {
                    providers.push(REFILL);
                    request.complete(refill(p))
                }
                Step::Entropy(request) => {
                    providers.extend(["E32z", REFILL]);
                    let Ok(request) = request.resume(EntropyOutcome::Seed(seed(p))) else {
                        return vec![format!("{}: budget overflow", row[0])];
                    };
                    request.complete(refill(p))
                }
            };
            format!("stop({word:08x})")
        }
        entry => return vec![format!("{}: unknown entry {entry}", row[0])],
    };
    let mut wrong = Vec::new();
    let mut check = |name: &str, got: String, want: &str| {
        if got != want {
            wrong.push(format!("{}: {name} {got} != {want}", row[0]));
        }
    };
    check("end", end, row[8]);
    check("buffer", buffer_label(&state.buffer, p), row[11]);
    check("cursor", state.cursor.to_string(), row[12]);
    check("key", key_label(&state.key_state, p), row[14]);
    check("base", state.base_budget.to_string(), row[15]);
    check("remaining", state.remaining.to_string(), row[16]);
    check("epoch", state.observed_epoch.to_string(), row[17]);
    let want: Vec<&str> = row[21].split(',').filter(|entry| *entry != "D").collect();
    check("providers", providers.join(","), &want.join(","));
    wrong
}

#[test]
fn thread_rng_state_matches_every_emulated_node115_row() {
    let rows = rows();
    assert_eq!(rows.len(), ROWS, "truncated or extended vector file");
    assert!(
        rows.iter().all(|row| row.len() == 23),
        "malformed vector row"
    );
    let mut failures = Vec::new();
    let mut wrong = Vec::new();
    for row in &rows {
        if matches!(row[8], "unwound" | "abort:oom") {
            // The initializer panicked or aborted before storing a box: there is no state.
            assert!(
                row[9..19].iter().all(|column| *column == "-") && row[19..21] == ["0", "0x0"],
                "{}: a failed initialization stored state",
                row[0]
            );
            failures.push(row[0]);
        } else {
            wrong.extend(replay(row));
        }
    }
    assert_eq!(failures, FAILURES);
    assert!(
        wrong.is_empty(),
        "{} mismatches:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn corrupted_init_rows_are_rejected() {
    // Negative controls: each edit of one target-derived column must be detected by the replay.
    let rows = rows();
    for (name, column, value) in [
        ("init-sse", 11, "refill"),
        ("init-sse", 12, "63"),
        ("init-sse", 14, "refill"),
        ("init-sse", 15, "65535"),
        ("init-sse", 16, "0"),
        ("init-sse", 17, "1"),
        ("first-draw-fork-0", 21, "E32z,E32z,R+120/6/+10"),
        ("first-draw-fork-1", 8, "stop(00000000)"),
        ("first-draw-fork-1", 17, "0"),
        ("first-draw-fork-2^63+1", 21, "E32z,E32z,R+120/6/+10"),
    ] {
        let row = rows.iter().find(|row| row[0] == name).unwrap();
        assert!(replay(row).is_empty(), "{name} does not replay");
        let mut corrupted = row.clone();
        corrupted[column] = value;
        assert!(
            !replay(&corrupted).is_empty(),
            "{name} column {column} corruption accepted"
        );
    }
}
