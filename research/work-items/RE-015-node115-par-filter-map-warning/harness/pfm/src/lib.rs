//! Large par_filter_map result warning (node 115 FDE 0x46dc2d0). MIT.
use global_constants::{AwsName, STATIC_CONFIG};
use std::sync::atomic::{AtomicBool, Ordering};
mod limited_display;
use limited_display::LimitedDisplay;

static FLAG: AtomicBool = AtomicBool::new(false);
pub fn set_flag(v: bool) { FLAG.store(v, Ordering::Relaxed) }

fn quiet(a: AwsName) -> bool {
    use AwsName::*;
    matches!(a, SoloTestnet | SoloMainnet | LockerTestnet | LockerMainnet | RpcTestnet | RpcSandbox | RpcMainnet | RpcMainnet2 | Ea2 | SoloSandbox)
}
fn heavy(a: AwsName) -> bool {
    use AwsName::*;
    matches!(a, HeavyTestnet | HeavyMainnet | WebSandbox)
}

pub fn should_log() -> bool {
    quiet(STATIC_CONFIG.aws_name) || heavy(STATIC_CONFIG.aws_name) || FLAG.load(Ordering::Relaxed)
}

#[inline(never)]
pub fn check_par_filter_map_res(res_len: usize, orig_len: usize) {
    if res_len > 20_000 {
        let msg = format!(
            "{} @@ [res_len: {:?}] @ [orig_len: {:?}]",
            LimitedDisplay(format_args!("large par_filter_map res")),
            LimitedDisplay(&res_len),
            LimitedDisplay(&orig_len)
        );
        if should_log() {}
        drop(msg);
    }
}
