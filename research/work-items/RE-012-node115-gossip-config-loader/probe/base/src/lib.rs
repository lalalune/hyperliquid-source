//! Types and callees around the fallback. `LimitedDisplay` is that of src/node115-base. MIT.
use std::fmt::{self, Display, Formatter, Write};
use std::hint::black_box;

pub mod file_mod_time_tracker;
pub use file_mod_time_tracker::FileModTimeTracker;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chain { Local, Sandbox, Testnet, Mainnet }

pub struct File { pub path: String, pub required: bool }

/// Opaque file access for the constructor below.
#[inline(never)]
pub fn is_file(path: &str) -> bool {
    black_box(path).is_empty()
}

#[inline(never)]
pub fn read(path: &str, chain: &Chain) -> anyhow::Result<String> {
    black_box(Err(anyhow::anyhow!("{path} {}", *chain as u8)))
}

#[inline(never)]
pub fn log(text: fmt::Arguments<'_>) {
    black_box(text);
}

/// Options of the rate-limited warning `0x150b310`.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct LogFields(Option<&'static str>, u8, u8, u8, u8, u8, u8);

#[inline(never)]
#[track_caller]
pub fn report(fields: LogFields, message: fmt::Arguments<'_>) {
    black_box((fields.0, fields.1, message, std::panic::Location::caller()));
}

/// Stand-in: 0x48 bytes, and 68 tags put `Ok` of a result at tag 0x44.
#[derive(Debug)]
#[repr(u8)]
pub enum NodeError {
    Pair([u64; 8]), Text(String), List(Vec<String>), Nested(Box<String>),
    N4, N5, N6, N7, N8, N9, N10, N11, N12, N13, N14, N15, N16, N17, N18, N19, N20, N21, N22,
    N23, N24, N25, N26, N27, N28, N29, N30, N31, N32, N33, N34, N35, N36, N37, N38, N39, N40,
    N41, N42, N43, N44, N45, N46, N47, N48, N49, N50, N51, N52, N53, N54, N55, N56, N57, N58,
    N59, N60, N61, N62, N63, MissingConfigFln(String), InvalidConfigFln { fln: String, err: String }, N66, N67,
}

impl Display for NodeError {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[inline(never)]
pub fn error(n: u64) -> NodeError {
    black_box(if n == 0 { NodeError::Text(String::new()) } else { NodeError::Pair([n; 8]) })
}

/// Display adapter used by the #115 timestamp diagnostic at 0x1567a50.
pub struct LimitedDisplay<T>(pub T);

struct LimitedWriter<'a, 'b> {
    out: &'a mut Formatter<'b>,
    remaining: usize,
}

impl Write for LimitedWriter<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.remaining == 0 {
            return Ok(());
        }
        let (prefix, left) = if let Some(left) = self.remaining.checked_sub(text.len()) {
            (text, left)
        } else {
            let mut end = self.remaining;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            (&text[..end], 0)
        };
        self.remaining = left;
        self.out.write_str(prefix)
    }
}

impl<T: Display> Display for LimitedDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut writer = LimitedWriter {
            out: f,
            remaining: 10_000,
        };
        write!(writer, "{}", self.0)?;
        if writer.remaining == 0 {
            writer.out.write_str("[...]")
        } else {
            Ok(())
        }
    }
}
