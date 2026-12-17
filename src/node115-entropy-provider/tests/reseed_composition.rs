//! Composes the provider model with the policy crate on the node #115 reseed
//! rows.
//!
//! `../node115-rng-buffer-selection/tests/target_emulation.tsv` has 127 rows,
//! re-derived from the #115 bytes by
//! `research/work-items/RE-001-node115-rng-reseed-emulation/verify.py`. Its
//! entropy column is a supplied premise: the emulated provider at slot
//! `0x64e22f8` wrote the fixture seed and returned 0 (`ok`), or returned a
//! status (`fail:N`, `allocfail:N`). Here `entropy_outcome` runs the provider
//! model over scripted imports to produce every premise the provider can
//! produce. Seeds come from four import paths and failures from three. The
//! composed policy state must equal the target columns.
//!
//! The provider returns 0, a positive errno other than 4, `0x80000001` or
//! `0x80000002` (return sites `0x1771b6b`, `0x1771989`, `0x1771a85`,
//! `0x1771a8f` and `0x1771bda`). The 12 `fail:2147483648` rows are outside
//! that set, so no import script reaches them; they keep the premise.
//!
//! The fixtures below are copied from the policy crate's
//! `tests/target_emulation.rs`, which defines the emulation's hook data.

use node115_entropy_provider::{Cache, Caches, Os, UNINIT, entropy_outcome};
use node115_rng_buffer_selection::{EntropyOutcome, RefillOutput, State, Step, begin};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::CStr;

const VECTORS: &str = include_str!("../../node115-rng-buffer-selection/tests/target_emulation.tsv");
const ROWS: usize = 127;
const EINTR: i32 = 4;
const ENOSYS: i32 = 38;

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

/// One scripted import result: the return value and the errno it sets.
type Call = (i64, Option<i32>);
type Script = Vec<(&'static str, Vec<Call>)>;

/// Imports returning scripted results; positive reads and getrandom calls
/// copy the next bytes of `source`.
struct FixtureOs {
    source: [u8; 32],
    produced: usize,
    script: BTreeMap<&'static str, VecDeque<Call>>,
    errno: i32,
    problems: Vec<String>,
}

impl FixtureOs {
    fn new(source: [u8; 32], script: Script) -> Self {
        Self {
            source,
            produced: 0,
            script: script
                .into_iter()
                .map(|(name, calls)| (name, calls.into()))
                .collect(),
            errno: 0x5eed,
            problems: Vec::new(),
        }
    }

    fn take(&mut self, name: &'static str, fallback: i64) -> i64 {
        match self.script.get_mut(name).and_then(VecDeque::pop_front) {
            Some((result, errno)) => {
                if let Some(errno) = errno {
                    self.errno = errno;
                }
                result
            }
            None => {
                self.problems.push(format!("unscripted {name}"));
                self.errno = 0x5eed;
                fallback
            }
        }
    }

    fn copy(&mut self, dest: &mut [u8], result: i64) -> isize {
        if result > 0 {
            let count = usize::try_from(result).unwrap().min(dest.len());
            let end = (self.produced + count).min(self.source.len());
            let available = end - self.produced;
            dest[..available].copy_from_slice(&self.source[self.produced..end]);
            self.produced = end;
        }
        isize::try_from(result).unwrap()
    }

    fn finish(mut self) -> Vec<String> {
        for (name, calls) in &self.script {
            if !calls.is_empty() {
                self.problems.push(format!("unused {name} script"));
            }
        }
        self.problems
    }
}

impl Os for FixtureOs {
    fn getrandom(&mut self, dest: &mut [u8]) -> isize {
        let result = self.take("getrandom", 0);
        self.copy(dest, result)
    }

    fn errno(&mut self) -> i32 {
        self.errno
    }

    fn lock(&mut self, _fd: &mut u64) {}

    fn unlock(&mut self) {}

    fn open(&mut self, _path: &CStr, _flags: i32) -> i32 {
        i32::try_from(self.take("open", -1)).unwrap()
    }

    fn poll(&mut self, _fd: i32, _events: i16, _timeout: i32) -> i32 {
        i32::try_from(self.take("poll", -1)).unwrap()
    }

    fn close(&mut self, _fd: i32) {}

    fn read(&mut self, _fd: i32, dest: &mut [u8]) -> isize {
        let result = self.take("read", 0);
        self.copy(dest, result)
    }

    fn stored(&mut self, _cache: Cache, _value: u64) {}
}

/// Deliberate deviations used as negative controls.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Variant {
    Exact,
    /// The imports deliver 31 seed bytes and then return 0.
    Truncated,
    /// The imports deliver the seed starting at its second byte.
    Shifted,
    /// A failure premise is scripted as a successful 32-byte getrandom.
    FailureIgnored,
}

/// Import scripts that make the provider return status 0 with the seed.
fn seed_path(index: usize) -> (Caches, Script) {
    let caches = |has_getrandom, fd| Caches { has_getrandom, fd };
    match index % 4 {
        0 => (caches(1, UNINIT), vec![("getrandom", vec![(32, None)])]),
        1 => (
            caches(UNINIT, UNINIT),
            vec![("getrandom", vec![(0, None), (10, None), (22, None)])],
        ),
        2 => (
            caches(0, 7),
            vec![("read", vec![(8, None), (-1, Some(EINTR)), (24, None)])],
        ),
        _ => (
            caches(UNINIT, UNINIT),
            vec![
                ("getrandom", vec![(-1, Some(ENOSYS))]),
                ("open", vec![(3, None), (4, None)]),
                ("poll", vec![(1, None)]),
                ("read", vec![(32, None)]),
            ],
        ),
    }
}

/// Import scripts that make the provider return `status`, or `None` when no
/// script can.
fn failure_path(index: usize, status: u32) -> Option<(Caches, &'static str, Call)> {
    let errno = match status {
        0x8000_0001 => 0,
        0x8000_0002 => {
            return Some((
                Caches {
                    has_getrandom: 1,
                    fd: UNINIT,
                },
                "getrandom",
                (0, None),
            ));
        }
        4 => return None,
        _ => i32::try_from(status).ok().filter(|&errno| errno > 0)?,
    };
    Some(match index % 3 {
        0 => (
            Caches {
                has_getrandom: 1,
                fd: UNINIT,
            },
            "getrandom",
            (-1, Some(errno)),
        ),
        1 => (
            Caches {
                has_getrandom: 0,
                fd: 7,
            },
            "read",
            (-1, Some(errno)),
        ),
        _ => (
            Caches {
                has_getrandom: 0,
                fd: UNINIT,
            },
            "open",
            (-1, Some(errno)),
        ),
    })
}

/// The provider-derived outcome for one entropy premise, or `None` if the
/// premise is outside the provider's status range.
fn provide(
    entropy: &str,
    p: u8,
    index: usize,
    variant: Variant,
) -> Option<(EntropyOutcome, Vec<String>)> {
    let mut source = seed(p);
    let getrandom_cached = Caches {
        has_getrandom: 1,
        fd: UNINIT,
    };
    let (mut caches, script) = if entropy == "ok" {
        match variant {
            Variant::Truncated => (
                getrandom_cached,
                vec![("getrandom", vec![(31, None), (0, None)])],
            ),
            Variant::Shifted => {
                source.rotate_left(1);
                seed_path(index)
            }
            _ => seed_path(index),
        }
    } else {
        let status: u32 = entropy.split_once(':').unwrap().1.parse().unwrap();
        let (caches, name, call) = failure_path(index, status)?;
        if variant == Variant::FailureIgnored {
            (getrandom_cached, vec![("getrandom", vec![(32, None)])])
        } else {
            (caches, vec![(name, vec![call])])
        }
    };
    let mut os = FixtureOs::new(source, script);
    let outcome = entropy_outcome(&mut caches, &mut os);
    Some((outcome, os.finish()))
}

/// Every difference between the composed run and one target row, or `None`
/// for a premise the provider cannot produce.
fn compose(index: usize, row: &[&str], variant: Variant) -> Option<Vec<String>> {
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
    let mut wrong = Vec::new();
    let mut at_refill = None;
    let (kind, word) = match begin(&mut state, number(5)) {
        Step::Word(word) => ("word", Some(word)),
        Step::Refill(request) => {
            let s = request.state();
            at_refill = Some((s.remaining, s.observed_epoch, s.key_state));
            ("refill", Some(request.complete(output())))
        }
        Step::Entropy(request) => {
            let (outcome, problems) = provide(entropy, p, index, variant)?;
            wrong.extend(problems);
            if entropy.starts_with("allocfail") {
                // The target aborts in the error-box allocation after the
                // provider failed; the request is dropped without effects.
                if matches!(outcome, EntropyOutcome::Seed(_)) {
                    wrong.push("allocfail premise produced a seed".to_owned());
                }
                ("alloc-abort", None)
            } else {
                match request.resume(outcome) {
                    Ok(request) => {
                        let s = request.state();
                        at_refill = Some((s.remaining, s.observed_epoch, s.key_state));
                        ("reseed", Some(request.complete(output())))
                    }
                    Err(_) => ("overflow", None),
                }
            }
        }
    };
    let mut check = |field: &str, got: String, want: String| {
        if got != want {
            wrong.push(format!("{field} {got} != target {want}"));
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
    Some(wrong)
}

fn rows() -> Vec<Vec<&'static str>> {
    let rows: Vec<Vec<&str>> = VECTORS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').collect())
        .collect();
    assert_eq!(rows.len(), ROWS);
    assert!(rows.iter().all(|row| row.len() == 22));
    rows
}

struct Run {
    composed: usize,
    premise_only: BTreeSet<String>,
    failing: BTreeMap<String, Vec<String>>,
}

fn run(variant: Variant) -> Run {
    let mut result = Run {
        composed: 0,
        premise_only: BTreeSet::new(),
        failing: BTreeMap::new(),
    };
    for (index, row) in rows().iter().enumerate() {
        match compose(index, row, variant) {
            None => {
                result.premise_only.insert(row[0].to_owned());
            }
            Some(wrong) => {
                result.composed += 1;
                if !wrong.is_empty() {
                    result.failing.insert(row[0].to_owned(), wrong);
                }
            }
        }
    }
    result
}

fn cases(label: impl Fn(&str) -> bool) -> BTreeSet<String> {
    rows()
        .iter()
        .filter(|row| row[10] != "word" && row[10] != "refill" && label(row[7]))
        .map(|row| row[0].to_owned())
        .collect()
}

#[test]
fn provider_outcomes_reproduce_reseed_rows() {
    let result = run(Variant::Exact);
    for (case, wrong) in &result.failing {
        for difference in wrong {
            println!("MISMATCH reseed/{case} {difference}");
        }
    }
    assert!(
        result.failing.is_empty(),
        "{} composed rows differ",
        result.failing.len()
    );
    assert_eq!(result.composed, ROWS - 12);
    assert_eq!(
        result.premise_only,
        cases(|entropy| entropy == "fail:2147483648")
    );
    // 82 of the 94 entropy requests now take their outcome from the provider.
    assert_eq!(cases(|entropy| entropy != "fail:2147483648").len(), 82);
}

#[test]
fn provider_deviations_fail_reseed_rows() {
    let ok = cases(|entropy| entropy == "ok");
    let failures = cases(|entropy| entropy == "fail:1" || entropy.starts_with("allocfail"));
    assert_eq!((ok.len(), failures.len()), (68, 14));
    for (variant, expected) in [
        (Variant::Truncated, &ok),
        (Variant::Shifted, &ok),
        (Variant::FailureIgnored, &failures),
    ] {
        let failing: BTreeSet<String> = run(variant).failing.into_keys().collect();
        assert_eq!(&failing, expected);
    }
}

#[test]
fn status_premises_outside_the_provider_range_have_no_script() {
    for status in [4, 0x8000_0000, 0x8000_0003, u32::MAX] {
        assert!(failure_path(0, status).is_none(), "{status:#x}");
    }
    for status in [1, 9, 11, 38, 0x7fff_ffff, 0x8000_0001, 0x8000_0002] {
        for index in 0..3 {
            let (mut caches, name, call) = failure_path(index, status).unwrap();
            let mut os = FixtureOs::new([0; 32], vec![(name, vec![call])]);
            let mut seed = [0; 32];
            let got = node115_entropy_provider::fill(&mut caches, &mut os, &mut seed);
            assert_eq!(got, status, "path {index}");
            assert!(os.finish().is_empty());
        }
    }
}

/// Sampled sweep supporting the return-site argument: one failing call with
/// each sampled errno, followed by enough successful calls for any retry, on
/// every import path. Every status must be 0, a positive errno other than 4,
/// `0x80000001` or `0x80000002`.
#[test]
fn sampled_provider_statuses_stay_in_range() {
    let errnos = (-64..=64).chain([i32::MIN, i32::MIN + 1, -1000, 1000, i32::MAX - 1, i32::MAX]);
    let mut statuses = BTreeSet::new();
    for errno in errnos {
        let fail = (-1, Some(errno));
        let device = |open: Vec<Call>, poll: Vec<Call>| -> Script {
            vec![("open", open), ("poll", poll), ("read", vec![(32, None)])]
        };
        let paths: [(Caches, Script); 6] = [
            (
                Caches {
                    has_getrandom: 1,
                    fd: UNINIT,
                },
                vec![("getrandom", vec![fail, (32, None)])],
            ),
            (
                Caches {
                    has_getrandom: 0,
                    fd: 7,
                },
                vec![("read", vec![fail, (32, None)])],
            ),
            (
                Caches {
                    has_getrandom: 0,
                    fd: UNINIT,
                },
                device(vec![fail, (3, None), (4, None)], vec![(1, None)]),
            ),
            (
                Caches {
                    has_getrandom: 0,
                    fd: UNINIT,
                },
                device(vec![(3, None), (4, None)], vec![fail, (1, None)]),
            ),
            (
                Caches {
                    has_getrandom: 0,
                    fd: UNINIT,
                },
                device(vec![(3, None), fail, (4, None)], vec![(1, None)]),
            ),
            (
                Caches {
                    has_getrandom: UNINIT,
                    fd: UNINIT,
                },
                {
                    let mut script = device(vec![(3, None), (4, None)], vec![(1, None)]);
                    script.push(("getrandom", vec![fail, (32, None)]));
                    script
                },
            ),
        ];
        for (mut caches, script) in paths {
            let mut os = FixtureOs::new([0; 32], script);
            statuses.insert(node115_entropy_provider::fill(
                &mut caches,
                &mut os,
                &mut [0; 32],
            ));
        }
    }
    for result in (-3..=40).filter(|&result| result != -1) {
        for (mut caches, name) in [
            (
                Caches {
                    has_getrandom: 1,
                    fd: UNINIT,
                },
                "getrandom",
            ),
            (
                Caches {
                    has_getrandom: 0,
                    fd: 7,
                },
                "read",
            ),
        ] {
            let mut os = FixtureOs::new([0; 32], vec![(name, vec![(result, None), (32, None)])]);
            statuses.insert(node115_entropy_provider::fill(
                &mut caches,
                &mut os,
                &mut [0; 32],
            ));
        }
    }
    let outside: Vec<u32> = statuses
        .iter()
        .copied()
        .filter(|&s| {
            !(s == 0
                || (1..=0x7fff_ffff).contains(&s) && s != 4
                || s == 0x8000_0001
                || s == 0x8000_0002)
        })
        .collect();
    assert!(outside.is_empty(), "{outside:x?}");
    assert!(
        statuses.contains(&0) && statuses.contains(&0x8000_0001) && statuses.contains(&0x8000_0002)
    );
    assert!(!statuses.contains(&0x8000_0000));
}
