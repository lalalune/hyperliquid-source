// Stand-ins for the file prefix and pointer-sized error payload.
// The verifier appends the pinned crate's definitions and method bodies.
mod anyhow {
    pub type Result<T> = std::result::Result<T, Box<u8>>;
}
#[repr(C)]
pub struct LogFile {
    prefix: [usize; 3],
    len: u64,
}
pub trait Trigger: std::fmt::Debug + Send + Sync + 'static {
    fn trigger(&self, file: &LogFile) -> anyhow::Result<bool>;
    fn is_pre_process(&self) -> bool;
}
pub static TRIGGER: &dyn Trigger = &SizeTrigger { limit: 209715200 };

#[test]
fn check_layout_and_threshold() {
    use std::mem::{offset_of, size_of};
    let layout = (size_of::<FixedWindowRoller>(), size_of::<Compression>(),
                  offset_of!(FixedWindowRoller, compression),
                  offset_of!(FixedWindowRoller, base), offset_of!(FixedWindowRoller, count));
    println!("roller (size, compression size, compression/base/count offsets) {layout:?}");
    assert_eq!(layout, (32, 0, 32, 24, 28));
    assert!(!TRIGGER.is_pre_process());
    for (len, expected) in [(209715199, false), (209715200, false), (209715201, true),
                            (u64::MAX, true)] {
        let roll = TRIGGER.trigger(&LogFile { prefix: [0; 3], len }).unwrap();
        println!("estimate {len} roll {roll}");
        assert_eq!(roll, expected);
    }
}
