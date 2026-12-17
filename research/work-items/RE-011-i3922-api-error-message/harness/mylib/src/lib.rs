use std::sync::LazyLock;
pub struct Cfg { pub words: [u64; 9], pub kind: u8 }
fn init_cfg() -> Cfg { Cfg { words: [std::hint::black_box(7); 9], kind: std::hint::black_box(3) } }
pub static CFG: LazyLock<Cfg> = LazyLock::new(init_cfg);

pub enum Inner {
    V0([u64; 11]), V1(u8), V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18,
    V19, V20, V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31, V32, V33, V34, V35, V36,
}
impl std::fmt::Display for Inner {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self { Inner::V0(w) => write!(f, "v0 {}", w[0]), _ => f.write_str("inner") }
    }
}
pub enum Inner3 { P(u64), Q(u64) }
pub enum Inner2 { X(Inner3), C, D, E }
impl std::fmt::Display for Inner2 {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self { Inner2::X(_) => "x", _ => "other" })
    }
}
