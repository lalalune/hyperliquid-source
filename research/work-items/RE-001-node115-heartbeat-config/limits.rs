#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Limits {
    dry_run: bool,
    latency_ema_jail_threshold: f64,
}
impl serde::Serialize for Limits {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut o = s.serialize_struct("Limits", 2)?;
        o.serialize_field("dry_run", &self.dry_run)?;
        o.serialize_field(
            "latency_ema_jail_threshold",
            &self.latency_ema_jail_threshold,
        )?;
        o.end()
    }
}
fn main() {
    black_box(fu::write_value::<Limits> as fn(&Limits, &str) -> anyhow::Result<()>);
}
