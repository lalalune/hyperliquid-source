use fu::write_value;
use serde::{Serialize, Serializer};
use std::hint::black_box;

struct V(u64);
impl Serialize for V {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(black_box(self.0))
    }
}

#[repr(C)]
pub struct Env {
    pub head: [u64; 3],
    pub home: String,
    pub tail: [u64; 4],
}

fn init_env() -> Env {
    Env { head: [0; 3], home: std::env::var("HOME").unwrap(), tail: [0; 4] }
}

pub static ENV: std::sync::LazyLock<Env> = std::sync::LazyLock::new(init_env);

#[inline]
pub fn data_path(tag: &&str) -> String {
    let env = &*ENV;
    let file = format!("{}.{}", *tag, if *tag == "abci_state" { "rmp" } else { "json" });
    format!("{}/hyperliquid_data/{}", env.home, file)
}

#[track_caller]
pub fn save_named<T: Serialize>(name: &&str, value: &T) {
    let path = data_path(name);
    write_value(value, &path).unwrap();
}


#[inline(never)]
pub fn save_visor(v: u64) {
    save_named(&"visor_abci_state", &V(v))
}

#[inline(never)]
pub fn save_other(v: u64) {
    save_named(&"abci_state", &V(v))
}

