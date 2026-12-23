use node115_fees::rate_selection_triplets::{
    FeeSelectionContext, IgnoreTripletOverflows, PackedNaiveDate,
};
use node115_fees::selection::{MmRow, driver::RefreshInputs};

#[test]
fn unsplit_worker_preserves_owners_and_skips_empty_results() {
    let cases = include_str!(
        "../../../research/work-items/RE-004-node115-fee-tier-selection-115/refresh-worker/cases.txt"
    );
    let mut checked = 0;
    for supply in [None, Some(0), Some(9)] {
        let inputs = RefreshInputs {
            today: PackedNaiveDate(0xfc8011),
            exchange_lane0: 1700,
            supply,
        };
        let rows: [[u8; 96]; 4] = std::array::from_fn(|i| {
            let mut row = [0xa5; 96];
            for (j, byte) in row[72..92].iter_mut().enumerate() {
                *byte = (20 * i + j + 1) as u8;
            }
            row
        });
        let mut ctx = FeeSelectionContext {
            window_today: inputs.today.0,
            mm_rows: vec![MmRow {
                maker_fraction_cutoff: 0.5,
                add: -0.001,
            }],
            ..Default::default()
        };
        let sub = [200; 20];
        let mut expected = Vec::new();
        for line in cases.lines().filter(|l| l.starts_with("4 ")) {
            let f: Vec<_> = line.split_whitespace().collect();
            if f[5].parse::<u64>().ok() != supply {
                continue;
            }
            let address =
                std::array::from_fn(|j| u8::from_str_radix(&f[2][2 * j..2 * j + 2], 16).unwrap());
            let req = inputs.for_user(address);
            assert_eq!(req.trial_today.to_string(), f[3]);
            assert_eq!(req.exchange_lane0.to_string(), f[4]);
            match f[1] {
                "0" => {
                    ctx.sub_accounts.insert(address, vec![sub]);
                }
                "1" => {
                    ctx.excluded_index.insert(address);
                }
                "2" | "3" => (),
                _ => panic!(),
            }
            let maker = if f[1] == "3" { 849 } else { 850 };
            ctx.spot_volumes
                .insert(address, [(0xfc76df, (maker, 0))].into());
            let len: usize = f[6].parse().unwrap();
            if len != 0 {
                expected.push((address, len));
            }
            checked += 1;
        }
        for count in [0, 1, 4] {
            let got = inputs
                .select_batch(&rows[..count], &ctx, &mut IgnoreTripletOverflows)
                .unwrap();
            let keys: Vec<_> = got.iter().map(|g| (g.owner, g.records.len())).collect();
            assert_eq!(keys, expected[..count.min(2)]);
            if count != 0 {
                assert_eq!(got[0].records[0].user, sub);
                assert_eq!(got[0].records[1].user, got[0].owner);
            }
        }
    }
    assert_eq!(checked, 12);
}
