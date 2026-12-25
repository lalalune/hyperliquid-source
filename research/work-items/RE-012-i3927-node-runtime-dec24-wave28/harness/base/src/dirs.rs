use std::sync::LazyLock;

/// 0x50 bytes with the root string at 0x18. Only that offset and the size are claimed.
pub struct Dirs {
    pub other: String,
    pub root: String,
    pub last: String,
    pub word: u64,
}

pub static DIRS: LazyLock<Dirs> = LazyLock::new(|| {
    let mut args = std::env::args();
    Dirs {
        other: args.next().unwrap(),
        root: args.next().unwrap(),
        last: args.next().unwrap(),
        word: 1,
    }
});
