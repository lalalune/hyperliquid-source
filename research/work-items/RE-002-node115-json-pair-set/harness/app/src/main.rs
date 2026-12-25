//! A set of (u8, u64) pairs read from JSON (0x3fc1c70). Compiled only, never linked or run.
use serde_core::de::{DeserializeOwned, Error as _};
use std::{collections::{BTreeMap, BTreeSet}, fs::File, hint::black_box, io::{self, Read}};

#[global_allocator]
static ALLOCATOR: jem_alloc::JemAlloc = jem_alloc::JemAlloc;

#[inline(never)]
fn read<T: DeserializeOwned>(text: &str) -> bool {
    serde_json::from_str::<T>(text).is_ok()
}

// Everything below only gives the called functions the further callers that a whole program has.

/// Messages with arguments of their own, as derived readers have them: `Error::custom` keeps its format template as an argument.
#[inline(never)]
fn missing(part: u64) -> serde_json::Error {
    serde_json::Error::custom(format_args!("missing part {part}"))
}
#[inline(never)]
fn unknown(part: &str) -> serde_json::Error {
    serde_json::Error::custom(format_args!("unknown part `{part}`, expected none"))
}

/// A reader that keeps its last error. `from_reader` drops it, a second place that drops an `io::Error` beside the JSON reader.
struct Kept {
    file: File,
    last: Option<io::Error>,
}
impl Read for Kept {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.file.read(to).map_err(|e| {
            let kind = e.kind();
            self.last = Some(e);
            kind.into()
        })
    }
}
#[cfg(not(neg_one_error_drop))]
#[inline(never)]
fn read_file(path: &str) -> Option<Vec<u64>> {
    serde_json::from_reader(Kept { file: File::open(path).ok()?, last: None }).ok()
}

/// Another map that is read and dropped.
#[inline(never)]
fn sum(map: BTreeMap<u8, u32>) -> u64 {
    map.into_iter().map(|(k, v)| k as u64 + v as u64).sum()
}

fn main() {
    let text: String = std::env::args().collect();
    black_box(read::<BTreeSet<(u8, u64)>>(&text));
    // Other values of the same document: they share the readers of u8, u64 and of sequences.
    black_box((read::<Vec<u8>>(&text), read::<(u8, u8)>(&text)));
    black_box((read::<BTreeSet<u8>>(&text), read::<BTreeMap<u64, u8>>(&text)));
    #[cfg(neg_nested)]
    black_box(read::<BTreeMap<u64, BTreeSet<(u8, u64)>>>(&text));
    black_box((missing(text.len() as u64), unknown(&text)));
    #[cfg(not(neg_one_error_drop))]
    black_box(read_file(&text));
    black_box(sum(black_box(BTreeMap::new())));
}
