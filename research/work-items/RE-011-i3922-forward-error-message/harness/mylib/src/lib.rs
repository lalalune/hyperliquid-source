use std::sync::LazyLock;
pub struct Cfg { pub words: [u64; 9], pub kind: u8 }
fn init_cfg() -> Cfg { Cfg { words: [std::hint::black_box(7); 9], kind: std::hint::black_box(3) } }
pub static CFG: LazyLock<Cfg> = LazyLock::new(init_cfg);
