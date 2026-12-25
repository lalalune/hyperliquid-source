//! Offline boundary. Nothing here runs a command, opens a file or a socket, or checks a signature.
use std::fmt::{self, Display, Formatter, Write};
use std::hint::black_box;
use std::sync::LazyLock;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Chain { Local, Sandbox, Testnet, Mainnet }

pub struct Signature { pub r: [u64; 4], pub s: [u64; 4], pub v: u64 }

#[repr(C)]
pub struct Settings { pub names: [String; 12], pub rest: [u64; 2], pub binaries_url: Option<String>, pub tail: [u64; 15] }
pub static SETTINGS: LazyLock<Settings> = LazyLock::new(|| black_box(None).unwrap());

/// As in src/node115-base: at most 10,000 bytes of a displayed value.
pub struct LimitedDisplay<T>(pub T);

struct LimitedWriter<'a, 'b> { out: &'a mut Formatter<'b>, remaining: usize }

impl Write for LimitedWriter<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.remaining == 0 { return Ok(()); }
        let (prefix, left) = if let Some(left) = self.remaining.checked_sub(text.len()) {
            (text, left)
        } else {
            let mut end = self.remaining;
            while !text.is_char_boundary(end) { end -= 1; }
            (&text[..end], 0)
        };
        self.remaining = left;
        self.out.write_str(prefix)
    }
}

impl<T: Display> Display for LimitedDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut writer = LimitedWriter { out: f, remaining: 10_000 };
        write!(writer, "{}", self.0)?;
        if writer.remaining == 0 { writer.out.write_str("[...]") } else { Ok(()) }
    }
}

#[inline(never)]
pub fn publisher_name(binary: u8, index: u64) -> String { black_box((|_, _| String::new()) as fn(u8, u64) -> String)(binary, index) }

#[repr(transparent)]
pub struct Shown(pub u8);
impl Display for Shown {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result { f.write_str(black_box("x"))?; f.write_str(black_box("y")) }
}
pub fn publisher_metadata_path(binary: u8, index: u64) -> String { format!("{}_metadata.json", publisher_name(binary, index)) }
