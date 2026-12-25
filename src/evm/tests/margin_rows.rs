use evm::address_reads::{execute_margin_summary_precompile, margin_rows::MarginAccount};
use evm::ReadPrecompileOutput;

fn position(key: u64, isolated: bool, leverage: u32, balance: i64, size: i64) -> [u8; 72] {
    let mut row = [0xaa; 72];
    row[..8].copy_from_slice(&key.to_le_bytes());
    row[8..12].copy_from_slice(&u32::from(isolated).to_le_bytes());
    row[12..16].copy_from_slice(&leverage.to_le_bytes());
    row[16..24].copy_from_slice(&balance.to_le_bytes());
    row[24..32].copy_from_slice(&size.to_le_bytes());
    row
}
#[test]
fn margin_read_from_mixed_positions() {
    let mut prices = [[0xff; 96]; 2];
    prices[0][32..40].copy_from_slice(&11i64.to_le_bytes());
    prices[1][32..40].copy_from_slice(&3i64.to_le_bytes());
    let rows = [
        position(10000, false, 4, 777, -3),
        position(20001, true, 7, -19, 4),
    ];
    let account = MarginAccount {
        balance: 5,
        positions: &rows,
    };
    let empty = MarginAccount {
        balance: 0,
        positions: &[],
    };
    let result = execute_margin_summary_precompile(
        &[0; 64],
        7336,
        &[prices],
        &empty,
        |_, _| Some(&account),
        |p, a| a.initial_summary(p),
        |_| unreachable!(),
    );
    // Cross -33 / 4 (unsigned floor), isolated -7 clipped only in lane two.
    let bytes = [-35i64, 8, 45, -14]
        .into_iter()
        .flat_map(|v| {
            let mut lane = [if v < 0 { 255 } else { 0 }; 32];
            lane[24..].copy_from_slice(&v.to_be_bytes());
            lane
        })
        .collect();
    assert_eq!(
        result,
        ReadPrecompileOutput::Ok {
            gas_used: 7336,
            bytes
        }
    );
}
#[test]
fn signed_min_and_ordered_saturation() {
    let mut price = [0; 96];
    price[32] = 1;
    let rows = [
        position(0, false, 1, 0, i64::MIN),
        position(10000, false, 1, 0, i64::MIN),
        position(20000, true, 1, i64::MAX, 1),
    ];
    let a = MarginAccount {
        balance: 1,
        positions: &rows,
    };
    assert_eq!(
        a.initial_summary(&[price]),
        (-1, u64::MAX, u64::MAX, i64::MAX)
    );
}
#[test]
fn invalid_snapshot_is_not_an_empty_account() {
    for (px, size, lev) in [
        (Some(-1i64), 1, 1),
        (Some(2), i64::MAX, 1),
        (Some(1), 1, 0),
        (None, 1, 1),
    ] {
        let prices = px.map(|p| {
            let mut row = [0; 96];
            row[32..40].copy_from_slice(&p.to_le_bytes());
            row
        });
        let rows = [position(0, false, lev, 0, size)];
        let a = MarginAccount {
            balance: 0,
            positions: &rows,
        };
        assert!(std::panic::catch_unwind(|| a.initial_summary(prices.as_slice())).is_err());
    }
}
