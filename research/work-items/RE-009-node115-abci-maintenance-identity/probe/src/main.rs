#![forbid(unsafe_code)]
use bridge::Store;
use std::sync::{Arc, LazyLock};
#[path = "../../../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use limited_display::LimitedDisplay;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
static CONFIG: LazyLock<String> = LazyLock::new(bridge::init);
const PRUNE_KEEP_EVM_CHECKPOINTS: usize = 100;
#[path = "../../../../../src/node115-abci/src/engine/maintenance.rs"]
mod maintenance;

impl maintenance::EvmMaintenance for Store {
    type Archive = Vec<String>;
    type Error = anyhow::Error;

    #[inline(always)]
    fn archive_previous_utc_day(&self) -> anyhow::Result<Self::Archive> {
        let date = bridge::offset(
            bridge::local(&bridge::now(), chrono::FixedOffset::east_opt(0).unwrap())
                .expect("Local time out of range for `NaiveDateTime`")
                .date(),
            -1,
        )
        .expect("`NaiveDate - TimeDelta` overflowed");
        bridge::tar(self, date)
    }
    #[inline(always)]
    fn archive_ready(&self) {
        LazyLock::force(&CONFIG);
    }
    #[inline(always)]
    fn archive_failed(&self, err: &Self::Error) {
        bridge::warn(
            bridge::warn_config(),
            format_args!(
                "{}",
                LimitedDisplay(format_args!("tar_evm_checkpoints failed: {}", *err))
            ),
        );
    }
    #[inline(always)]
    fn after_archive(&self) -> anyhow::Result<()> {
        bridge::cleanup(self)
    }
    #[inline(always)]
    fn after_archive_failed(&self, err: Self::Error) {
        bridge::warn_cleanup(err);
    }
    #[inline(always)]
    fn prune_lowest(&self, keep: usize) -> anyhow::Result<()> {
        bridge::prune(self, keep)
    }
    #[inline(always)]
    fn prune_failed(&self, err: &Self::Error) {
        bridge::warn(
            bridge::warn_config(),
            format_args!(
                "{}",
                LimitedDisplay(format_args!(
                    "prune_lowest_evm_checkpoints failed: {}",
                    *err
                ))
            ),
        );
    }
}
#[inline(never)]
pub fn dispatch(task: (Arc<Store>, bool)) {
    maintenance::dispatch_evm_maintenance(task)
}
fn main() {
    std::hint::black_box(dispatch as fn((Arc<Store>, bool)));
}
