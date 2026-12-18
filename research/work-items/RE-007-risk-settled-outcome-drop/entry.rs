use std::hint::black_box;
use std::ptr::drop_in_place;

fn main() {
    black_box(drop_in_place::<state::oracle_hip3::SettledOutcomeHistory> as *const ());
    black_box(drop_in_place::<state::spot_evm::SpotClearinghouse> as *const ());
}
