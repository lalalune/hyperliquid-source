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
#[track_caller]
#[inline(never)]
pub fn wait(spec: &WaitSpec) -> anyhow::Result<()> {
    black_box((spec, std::panic::Location::caller()));
    black_box(Ok(()))
}
