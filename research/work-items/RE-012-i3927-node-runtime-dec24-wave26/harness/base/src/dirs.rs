use std::{fmt, hint::black_box, sync::LazyLock};

#[derive(Clone, Copy)]
pub enum Chain {
    A,
    B,
    C,
}

/// 0x50 bytes with the chain at 0x48. Only that offset and the size are claimed.
pub struct Dirs {
    pub other: String,
    pub root: String,
    pub last: String,
    pub chain: Chain,
}

pub static DIRS: LazyLock<Dirs> = LazyLock::new(|| {
    let mut args = std::env::args();
    let chain = [Chain::A, Chain::B, Chain::C][args.len() % 3];
    Dirs {
        other: args.next().unwrap(),
        root: args.next().unwrap(),
        last: args.next().unwrap(),
        chain,
    }
});

/// The name of a chain in storage paths.
pub struct AwsName(pub Chain);

impl fmt::Display for AwsName {
    /// Stand-in for 0x1774e60.
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", black_box(self.0 as u8))
    }
}

/// Stand-in for the lazy value at 0x64f01c0, which describes the program arguments.
static ARGUMENTS: LazyLock<String> = LazyLock::new(|| std::env::args().collect());

pub fn arguments() -> &'static str {
    ARGUMENTS.as_str()
}

/// Stand-in for 0x154abf0.
#[inline(never)]
pub fn aws_profile() -> Option<String> {
    unsafe { crate::opaque(std::ptr::null()) };
    black_box(None)
}

/// Another thread without a result, so that an upstream crate holds the drop of its packet. In #115 that is `rayon-core`.
#[inline(never)]
pub fn other_thread() {
    std::thread::spawn(|| unsafe { crate::opaque(std::ptr::null()) });
}
