#[path = "../../../../src/node115-u256-decimal-scale/src/lib.rs"]
mod scale;

fn main() {
    let mut metadata = [0; 0x158];
    metadata[0x12c] = 1;
    for flag in 0..=255 {
        for amount in [0, 2, 34, 1 << 54, 0xccc_cccc_cccc_ccb] {
            let row = scale::scale_row(&metadata, Some([amount, 0, 0, 0]), 0.5, 97, flag).unwrap();
            let limit = u64::MAX - row.adjusted;
            for old in [
                0,
                1 << 63,
                limit - 1,
                limit,
                limit.saturating_add(1),
                u64::MAX,
            ] {
                let mut slot = old;
                let mut resolved = false;
                let mut overflow = false;
                let active = row.credit(
                    || {
                        resolved = true;
                        &mut slot
                    },
                    || overflow = true,
                );
                println!(
                    "{flag} {amount} {old} {slot} {} {} {}",
                    resolved as u8, overflow as u8, active as u8
                );
            }
        }
    }
    let mut slot = u64::MAX - 1;
    let row = scale::scale_row(&metadata, Some([4, 0, 0, 0]), 0.5, 0, 1).unwrap();
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        row.credit(|| &mut slot, || panic!("stop before write"))
    }));
    assert!(result.is_err());
    assert_eq!(slot, u64::MAX - 1);
}
