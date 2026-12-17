//! Replays the 61 rows of
//! `research/work-items/RE-001-node115-entropy-provider-emulation/vectors.tsv`,
//! which interpret the node #115 bytes `0x17718f0..0x1771bdc` with hooked
//! imports, through `fill`. The scripted `Os` reproduces that packet's hooks
//! (`verify.py`, class `Rig`): each call takes the next scripted result for its
//! import, a `[result, errno]` entry also sets the errno cell (initially
//! `0x5eed`), a positive result writes `min(result, len)` bytes of the counter
//! pattern `0x5a + 7n`, and the trace uses the same event text. Each row
//! compares status, both caches, the buffer and the whole trace, and fails on
//! unscripted or unused script entries. The 57 32-byte rows also drive
//! `entropy_outcome`, the reseed helper's request.

use node115_entropy_provider::{
    Cache, Caches, GETRANDOM_FLAGS, Os, SEED_BYTES, SYS_GETRANDOM, UNINIT, entropy_outcome, fill,
};
use node115_rng_buffer_selection::{EntropyOutcome, EntropyRequest};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::CStr;
use std::panic::{AssertUnwindSafe, catch_unwind};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-001-node115-entropy-provider-emulation/vectors.tsv"
);
const HEAD: &str =
    "#case\tlen\thas_before\tfd_before\tscript\tstatus\thas_after\tfd_after\tbuffer\ttrace";
const ERRNO_SEED: i32 = 0x5eed;
const GUARD: usize = 8;
const GUARD_MARK: u8 = 0xa5;
/// A runaway mutant fails its row instead of hanging the test.
const CALL_LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug)]
struct Entry {
    result: i64,
    errno: Option<i32>,
}

type Script = BTreeMap<String, VecDeque<Entry>>;

#[derive(Clone, Debug)]
struct Row {
    case: String,
    len: usize,
    has_before: u64,
    fd_before: u64,
    script: Script,
    race: Option<u64>,
    status: String,
    has_after: String,
    fd_after: String,
    buffer: String,
    trace: String,
}

fn word(value: u64) -> String {
    if value == UNINIT {
        "UNINIT".to_owned()
    } else {
        value.to_string()
    }
}

fn parse_word(text: &str) -> u64 {
    if text == "UNINIT" {
        UNINIT
    } else {
        text.parse().expect("cache word")
    }
}

/// The script column is compact JSON: an object whose values are arrays of
/// integers or `[result, errno]` pairs.
struct Json<'a> {
    text: &'a [u8],
    at: usize,
}

impl Json<'_> {
    fn eat(&mut self, byte: u8) {
        assert_eq!(
            self.text.get(self.at),
            Some(&byte),
            "script JSON at {}",
            self.at
        );
        self.at += 1;
    }

    fn peek(&self) -> u8 {
        self.text[self.at]
    }

    fn int(&mut self) -> i64 {
        let start = self.at;
        if self.peek() == b'-' {
            self.at += 1;
        }
        while self.peek().is_ascii_digit() {
            self.at += 1;
        }
        std::str::from_utf8(&self.text[start..self.at])
            .unwrap()
            .parse()
            .expect("script integer")
    }

    fn entry(&mut self) -> Entry {
        if self.peek() != b'[' {
            return Entry {
                result: self.int(),
                errno: None,
            };
        }
        self.eat(b'[');
        let result = self.int();
        self.eat(b',');
        let errno = i32::try_from(self.int()).expect("errno fits i32");
        self.eat(b']');
        Entry {
            result,
            errno: Some(errno),
        }
    }

    fn script(text: &str) -> Script {
        let mut json = Json {
            text: text.as_bytes(),
            at: 0,
        };
        let mut script = Script::new();
        json.eat(b'{');
        while json.peek() != b'}' {
            if !script.is_empty() {
                json.eat(b',');
            }
            json.eat(b'"');
            let start = json.at;
            while json.peek() != b'"' {
                json.at += 1;
            }
            let name = String::from_utf8(json.text[start..json.at].to_vec()).unwrap();
            json.eat(b'"');
            json.eat(b':');
            json.eat(b'[');
            let mut entries = VecDeque::new();
            while json.peek() != b']' {
                if !entries.is_empty() {
                    json.eat(b',');
                }
                entries.push_back(json.entry());
            }
            json.eat(b']');
            assert!(
                script.insert(name, entries).is_none(),
                "duplicate script key"
            );
        }
        json.eat(b'}');
        assert_eq!(json.at, json.text.len(), "trailing script JSON");
        script
    }
}

fn rows() -> Vec<Row> {
    let mut lines = VECTORS.lines();
    assert_eq!(lines.next(), Some(HEAD));
    lines
        .map(|line| {
            let cells: Vec<&str> = line.split('\t').collect();
            assert_eq!(cells.len(), 10, "row {line}");
            // The scripted race is the one hook input outside the script
            // column; the lock hook logs it as `other-thread:FD=<fd>`.
            let race = cells[9]
                .split(' ')
                .find_map(|event| event.strip_prefix("other-thread:FD="))
                .map(|fd| fd.parse().expect("race descriptor"));
            Row {
                case: cells[0].to_owned(),
                len: cells[1].parse().expect("len"),
                has_before: parse_word(cells[2]),
                fd_before: parse_word(cells[3]),
                script: Json::script(cells[4]),
                race,
                status: cells[5].to_owned(),
                has_after: cells[6].to_owned(),
                fd_after: cells[7].to_owned(),
                buffer: cells[8].to_owned(),
                trace: cells[9].to_owned(),
            }
        })
        .collect()
}

/// Negative-control lens: the model reads `to` where the hook stored `from`.
/// The model uses errno only in comparisons with 1, 4, 11, 38 and `<= 0` and
/// as a returned status, so a model that treated errno `from` exactly like
/// `to` takes the path the real model takes under this remap and returns the
/// same status. The trace still logs `from`.
#[derive(Clone, Copy)]
struct Remap {
    from: i32,
    to: i32,
}

struct Scripted {
    script: Script,
    errno: i32,
    produced: usize,
    base: usize,
    race: Option<u64>,
    remap: Option<Remap>,
    events: Vec<String>,
    errors: Vec<String>,
    calls: usize,
}

impl Scripted {
    /// `base` is the request's first byte; 0 learns it from the first fill
    /// call, which always starts at the buffer's first byte.
    fn new(row: &Row, base: usize, remap: Option<Remap>) -> Self {
        Self {
            script: row.script.clone(),
            errno: ERRNO_SEED,
            produced: 0,
            base,
            race: row.race,
            remap,
            events: Vec::new(),
            errors: Vec::new(),
            calls: 0,
        }
    }

    /// Unscripted calls and unused script entries.
    fn script_problems(&self) -> Vec<String> {
        let mut problems = self.errors.clone();
        let leftover: Vec<&String> = self
            .script
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, _)| k)
            .collect();
        if !leftover.is_empty() {
            problems.push(format!("unused script: {leftover:?}"));
        }
        problems
    }

    fn take(&mut self, name: &str) -> Option<i64> {
        self.calls += 1;
        assert!(self.calls <= CALL_LIMIT, "call limit");
        match self.script.get_mut(name).and_then(VecDeque::pop_front) {
            Some(entry) => {
                if let Some(errno) = entry.errno {
                    self.errno = errno;
                }
                Some(entry.result)
            }
            None => {
                self.errors.push(format!("unscripted call: {name}"));
                // A positive errno other than 4 and 11 ends every retry loop.
                self.errno = ERRNO_SEED;
                None
            }
        }
    }

    fn pointer(&mut self, dest: &[u8]) -> String {
        let address = dest.as_ptr() as usize;
        if self.base == 0 && !dest.is_empty() {
            self.base = address;
        }
        if self.base != 0 && (self.base..=self.base + 64).contains(&address) {
            format!("+{}", address - self.base)
        } else {
            format!("{address:#x}")
        }
    }

    fn produce(&mut self, dest: &mut [u8], result: i64) {
        if result > 0 {
            let count = usize::try_from(result).unwrap().min(dest.len());
            for (index, byte) in dest[..count].iter_mut().enumerate() {
                *byte = ((0x5a + 7 * (self.produced + index)) & 0xff) as u8;
            }
            self.produced += count;
        }
    }
}

impl Os for Scripted {
    fn getrandom(&mut self, dest: &mut [u8]) -> isize {
        let pointer = self.pointer(dest);
        let result = self.take("syscall").unwrap_or(0);
        self.produce(dest, result);
        self.events.push(format!(
            "syscall({SYS_GETRANDOM},{pointer},{},{GETRANDOM_FLAGS},al=0)={result}",
            dest.len()
        ));
        isize::try_from(result).unwrap()
    }

    fn errno(&mut self) -> i32 {
        self.events.push(format!("errno={}", self.errno));
        match self.remap {
            Some(Remap { from, to }) if from == self.errno => to,
            _ => self.errno,
        }
    }

    fn lock(&mut self, fd: &mut u64) {
        self.events.push("lock".to_owned());
        if let Some(race) = self.race {
            *fd = race;
            self.events.push(format!("other-thread:FD={race}"));
        }
    }

    fn unlock(&mut self) {
        self.events.push("unlock".to_owned());
    }

    fn open(&mut self, path: &CStr, flags: i32) -> i32 {
        let result = self.take("open").unwrap_or(-1);
        self.events.push(format!(
            "open({},{:#x},al=0)={result}",
            path.to_str().unwrap(),
            flags.cast_unsigned()
        ));
        i32::try_from(result).unwrap()
    }

    fn poll(&mut self, fd: i32, events: i16, timeout: i32) -> i32 {
        let result = self.take("poll").unwrap_or(-1);
        self.events.push(format!(
            "poll({{fd={fd},events={events},revents=0}},1,{timeout})={result}"
        ));
        i32::try_from(result).unwrap()
    }

    fn close(&mut self, fd: i32) {
        self.events.push(format!("close({fd})"));
    }

    fn read(&mut self, fd: i32, dest: &mut [u8]) -> isize {
        let pointer = self.pointer(dest);
        let result = self.take("read").unwrap_or(0);
        self.produce(dest, result);
        self.events
            .push(format!("read({fd},{pointer},{})={result}", dest.len()));
        isize::try_from(result).unwrap()
    }

    fn stored(&mut self, cache: Cache, value: u64) {
        let name = match cache {
            Cache::HasGetrandom => "HAS",
            Cache::Fd => "FD",
        };
        self.events.push(format!("{name}:={}", word(value)));
    }
}

/// Every difference between the replayed and the target row.
fn replay(row: &Row, remap: Option<Remap>) -> Vec<String> {
    let run = catch_unwind(AssertUnwindSafe(|| {
        let mut storage = vec![GUARD_MARK; row.len + GUARD];
        storage[..row.len].fill(0);
        let mut os = Scripted::new(row, storage.as_ptr() as usize, remap);
        let mut caches = Caches {
            has_getrandom: row.has_before,
            fd: row.fd_before,
        };
        let status = fill(&mut caches, &mut os, &mut storage[..row.len]);
        (status, caches, storage, os)
    }));
    let Ok((status, caches, storage, os)) = run else {
        return vec!["panic".to_owned()];
    };
    let buffer = if row.len == 0 {
        "-".to_owned()
    } else {
        storage[..row.len]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    let mut differences = os.script_problems();
    if storage[row.len..].iter().any(|&byte| byte != GUARD_MARK) {
        differences.push("write past the request".to_owned());
    }
    for (field, expected, actual) in [
        ("status", &row.status, format!("{status:#x}")),
        ("has_after", &row.has_after, word(caches.has_getrandom)),
        ("fd_after", &row.fd_after, word(caches.fd)),
        ("buffer", &row.buffer, buffer),
        ("trace", &row.trace, os.events.join(" ")),
    ] {
        if *expected != actual {
            differences.push(format!("{field}: target {expected:?}, model {actual:?}"));
        }
    }
    differences
}

/// Names of the rows that differ, printing one `MISMATCH` line per difference.
fn failing(rows: &[Row], remap: Option<Remap>) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for row in rows {
        for difference in replay(row, remap) {
            println!("MISMATCH {} {difference}", row.case);
            names.insert(row.case.clone());
        }
    }
    names
}

/// `entropy_outcome` on one 32-byte target row: status 0 must yield the
/// target buffer as the seed and any other status `Unavailable`, with the
/// row's caches and trace.
fn adapt(row: &Row) -> Vec<String> {
    let run = catch_unwind(AssertUnwindSafe(|| {
        let mut os = Scripted::new(row, 0, None);
        let mut caches = Caches {
            has_getrandom: row.has_before,
            fd: row.fd_before,
        };
        let outcome = entropy_outcome(&mut caches, &mut os);
        (outcome, caches, os)
    }));
    let Ok((outcome, caches, os)) = run else {
        return vec!["panic".to_owned()];
    };
    let outcome = match outcome {
        EntropyOutcome::Seed(seed) => {
            let hex: String = seed.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("Seed({hex})")
        }
        EntropyOutcome::Unavailable => "Unavailable".to_owned(),
    };
    let expected = if row.status == "0x0" {
        format!("Seed({})", row.buffer)
    } else {
        "Unavailable".to_owned()
    };
    let mut differences = os.script_problems();
    for (field, expected, actual) in [
        ("outcome", &expected, outcome),
        ("has_after", &row.has_after, word(caches.has_getrandom)),
        ("fd_after", &row.fd_after, word(caches.fd)),
        ("trace", &row.trace, os.events.join(" ")),
    ] {
        if *expected != actual {
            differences.push(format!("{field}: target {expected:?}, model {actual:?}"));
        }
    }
    differences
}

#[test]
fn adapter_outcome_follows_target_status() {
    assert_eq!(SEED_BYTES, EntropyRequest::BYTES);
    let rows = rows();
    let requests: Vec<&Row> = rows.iter().filter(|row| row.len == SEED_BYTES).collect();
    assert_eq!(requests.len(), 57);
    let mut names = BTreeSet::new();
    for row in requests {
        for difference in adapt(row) {
            println!("MISMATCH adapter/{} {difference}", row.case);
            names.insert(row.case.clone());
        }
    }
    assert!(names.is_empty(), "adapter rows differ: {names:?}");
}

#[test]
fn target_rows_replay_exactly() {
    let rows = rows();
    assert_eq!(rows.len(), 61);
    assert_eq!(rows.iter().filter(|row| row.race.is_some()).count(), 1);
    let names = failing(&rows, None);
    assert!(
        names.is_empty(),
        "{} of {} target rows differ: {names:?}",
        names.len(),
        rows.len()
    );
}

type Corruption = (&'static str, fn(&mut Row));

/// Each compared field is live: corrupting it in one target row fails that row
/// on exactly that field.
#[test]
fn corrupted_target_fields_are_detected() {
    let rows = rows();
    let row = rows.iter().find(|row| row.case == "i-ok").unwrap();
    let corruptions: [Corruption; 5] = [
        ("status", |r| r.status = "0x80000002".to_owned()),
        ("has_after", |r| r.has_after = "1".to_owned()),
        ("fd_after", |r| r.fd_after = "3".to_owned()),
        ("buffer", |r| r.buffer.replace_range(0..2, "5b")),
        ("trace", |r| {
            r.trace = r.trace.replace("FD:=4 unlock", "unlock FD:=4")
        }),
    ];
    for (field, corrupt) in corruptions {
        let mut bad = row.clone();
        corrupt(&mut bad);
        let differences = replay(&bad, None);
        assert_eq!(differences.len(), 1, "{field}: {differences:?}");
        assert!(
            differences[0].starts_with(field),
            "{field}: {differences:?}"
        );
    }
}

/// Behavioural negative controls: a model that retried or classified one
/// errno differently would fail exactly these target rows.
#[test]
fn errno_policy_deviations_fail_target_rows() {
    let rows = rows();
    let controls: [(&str, Remap, &[&str]); 5] = [
        (
            "retry errno 5 like 4",
            Remap { from: 5, to: 4 },
            &["i-read-eio"],
        ),
        (
            "retry errno 11 in the fill and open loops",
            Remap { from: 11, to: 4 },
            &[
                "f-eagain",
                "g-eagain",
                "i-random-eagain",
                "i-urandom-eagain",
            ],
        ),
        (
            "never retry errno 4",
            Remap { from: 4, to: 5 },
            &[
                "f-eintr",
                "g-eintr",
                "g-eintr-split",
                "i-open-eintr",
                "i-poll-eintr",
            ],
        ),
        (
            "probe treats EPERM as available",
            Remap { from: 1, to: 22 },
            &["p-eperm"],
        ),
        (
            "errno 0 treated as ENOSYS instead of 0x80000001",
            Remap { from: 0, to: 38 },
            &[
                "f-errno0",
                "g-errno0",
                "i-poll-errno0",
                "i-random-errno0",
                "i-urandom-errno0",
                "p-errno0",
            ],
        ),
    ];
    for (name, remap, expected) in controls {
        let names = failing(&rows, Some(remap));
        let expected: BTreeSet<String> = expected.iter().map(|&case| case.to_owned()).collect();
        assert_eq!(names, expected, "{name}");
    }
}
