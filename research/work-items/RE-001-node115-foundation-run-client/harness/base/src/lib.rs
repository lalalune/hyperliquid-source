//! Node #115 base: client command entry (stand-in layout) and the API route names.
#[path = "../../../../../../src/node115-base/src/api_url.rs"]
pub mod api_url;
pub use api_url::ApiUrl;

/// 0xb0-byte command entry built at 0x1564b30 (stand-in fields, same size).
pub struct Entry {
    pub name: String,
    pub args: Vec<String>,
    pub log: String,
    pub hook: Box<dyn Fn() + Send>,
    pub io: Io,
    pub words: [u64; 7],
    pub kind: u8,
    pub flag: u8,
}

/// Optional redirections closed on drop (the target compares +0x80 with 2, then closes four descriptors unless -1).
pub enum Io {
    Pipes { a: u32, b: u32, fds: [Option<std::os::fd::OwnedFd>; 4] },
    Inherit,
    Null,
}

/// Stand-in for the command builder at 0x1564b30.
#[inline(never)]
pub fn prepare(name: &str, arg: String, kind: u8, flag: u8, log: Option<String>) -> Entry {
    Entry { name: name.to_string(), args: vec![arg], log: log.unwrap_or_default(), hook: Box::new(|| ()), io: Io::Null, words: [0; 7], kind, flag }
}

/// Stand-in for the initial dispatch loop at 0x1565f40.
#[inline(never)]
pub fn dispatch(entries: Vec<Entry>) -> ! {
    std::hint::black_box(&entries);
    std::process::abort()
}
