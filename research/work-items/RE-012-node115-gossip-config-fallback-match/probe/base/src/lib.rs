//! Types and callees around the fallback. `LimitedDisplay` is that of src/node115-base. MIT.
use std::fmt::{self, Display, Formatter, Write};
use std::hint::black_box;

#[derive(Clone, Copy)]
pub enum Chain { Mainnet, Testnet, Local }

pub struct File { pub path: String, pub required: bool }

/// 0x90 bytes, in the drop order of `0x56378d0`.
pub struct FileModTimeTracker<T> {
    pub path: String,
    pub value: T,
    pub period: f64,
    pub checked: (u64, u32),
    pub error: Option<anyhow::Error>,
    pub modified: (u64, u32),
}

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

impl<T: Default + From<String>> FileModTimeTracker<T> {
    /// Stand-in for `0x57d2200`, in outline only. Not `inline(never)`: rustc would export it, and
    /// the target calls it directly.
    #[track_caller]
    pub fn new(file: File, chain: &Chain) -> Self {
        let (value, error) = if is_file(&file.path) {
            match read(&file.path, chain) {
                Ok(text) => (T::from(text), None),
                Err(error) => {
                    log(format_args!("could not load file, using default: {error}"));
                    (T::default(), Some(error))
                }
            }
        } else {
            if file.required {
                read(&file.path, chain).unwrap();
            }
            (T::default(), None)
        };
        Self { path: file.path, value, period: 5.0, checked: (0, 0), error, modified: (0, 0) }
    }
}

/// Stand-in: 0x48 bytes, and 68 tags put `Ok` of a result at tag 0x44.
#[derive(Debug)]
#[repr(u8)]
pub enum NodeError {
    Pair(String, String, [u64; 2]),
    Text(String),
    List(Vec<String>),
    Nested(Box<String>),
    N4, N5, N6, N7, N8, N9, N10, N11, N12, N13, N14, N15, N16, N17, N18, N19, N20, N21, N22,
    N23, N24, N25, N26, N27, N28, N29, N30, N31, N32, N33, N34, N35, N36, N37, N38, N39, N40,
    N41, N42, N43, N44, N45, N46, N47, N48, N49, N50, N51, N52, N53, N54, N55, N56, N57, N58,
    N59, N60, N61, N62, N63, N64, N65, N66, N67,
}

impl Display for NodeError {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[inline(never)]
pub fn error(n: u64) -> NodeError {
    black_box(if n == 0 { NodeError::Text(String::new()) } else { NodeError::Pair(String::new(), String::new(), [n; 2]) })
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
