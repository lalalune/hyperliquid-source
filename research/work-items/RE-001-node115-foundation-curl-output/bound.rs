use node115_base::curl::{Temporary, WaitSpec};
use std::hint::black_box;
pub struct Temp;
impl Temporary for Temp {
    #[inline(never)]
    fn suffix() -> String {
        black_box(String::new as fn() -> String)()
    }
    #[inline(never)]
    fn remove(path: &str) -> anyhow::Result<bool> {
        black_box(|_: &str| Ok(false))(path)
    }
}
#[inline(never)]
pub fn read(spec: WaitSpec) -> anyhow::Result<String> {
    black_box(spec);
    if black_box(false) {
        panic!()
    }
    black_box(Ok(String::new()))
}
