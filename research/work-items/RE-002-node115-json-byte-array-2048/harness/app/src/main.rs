#![forbid(unsafe_code)]

use serde_core::de::{Deserialize, Deserializer, Error as _};
use std::{
    collections::BTreeMap,
    fs::File,
    hint::black_box,
    io::{self, Read},
};

#[global_allocator]
static ALLOCATOR: jem_alloc::JemAlloc = jem_alloc::JemAlloc;

#[cfg(not(neg_width))]
const WIDTH: usize = 2048;
#[cfg(neg_width)]
const WIDTH: usize = 2047;

struct RawHash([u8; WIDTH]);

impl<'de> Deserialize<'de> for RawHash {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        serde_bytes::deserialize(d).map(Self)
    }
}

mod a {
    use super::RawHash;

    #[inline(never)]
    pub fn read_raw(text: &str) -> bool {
        serde_json::from_str::<RawHash>(text).is_ok()
    }
}

mod b {
    use super::RawHash;

    #[inline(never)]
    pub fn read_wrapped(text: &str) -> bool {
        serde_json::from_str::<(u64, u64, RawHash)>(text).is_ok()
    }
}

#[inline(never)]
fn read_u8_map(text: &str) -> bool {
    serde_json::from_str::<BTreeMap<String, u8>>(text).is_ok()
}

#[inline(never)]
fn read_u8_pair(text: &str) -> bool {
    serde_json::from_str::<(u8, u8, u8)>(text).is_ok()
}

#[inline(never)]
fn missing(part: u64) -> serde_json::Error {
    serde_json::Error::custom(format_args!("missing part {part}"))
}

#[inline(never)]
fn unknown(part: &str) -> serde_json::Error {
    serde_json::Error::custom(format_args!("unknown part `{part}`, expected none"))
}

struct Kept {
    file: File,
    last: Option<io::Error>,
}

impl Read for Kept {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.file.read(to).map_err(|e| {
            let k = e.kind();
            self.last = Some(e);
            k.into()
        })
    }
}

#[inline(never)]
fn read_file(path: &str) -> Option<Vec<u64>> {
    serde_json::from_reader(Kept {
        file: File::open(path).ok()?,
        last: None,
    })
    .ok()
}

fn main() {
    let text: String = std::env::args().collect();
    black_box(a::read_raw(&text));
    black_box(b::read_wrapped(&text));
    black_box(read_u8_map(&text));
    black_box(read_u8_pair(&text));
    black_box((missing(text.len() as u64), unknown(&text)));
    #[cfg(not(neg_one_error_drop))]
    black_box(read_file(&text));
}
