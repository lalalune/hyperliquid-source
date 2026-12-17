use rate::{Spec, cadence};
#[path = "../../../src/node115-base/src/sleep_retry.rs"]
mod retry;
#[inline(never)]
pub fn run(spec: &Spec, name: &str, times: Option<&[f64]>) -> anyhow::Result<()> {
    retry::sleep_retry(|| spec.wait(), name, times)
}
fn main() {
    std::hint::black_box(run as *const ());
}
