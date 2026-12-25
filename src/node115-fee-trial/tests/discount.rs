// RE-004 #3913. See RE-008-node115-fee-trial-source/discount-lanes
// for the independent SSE2 reference and the node115 instruction checks.
use node115_fee_trial::{start, Date, Outcome, State};

fn word(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

#[test]
fn discount_benefit_and_active_bits() {
    let now = Date::from_ce_days(719163).unwrap();
    let owner = [1; 20];
    let child = [2; 20];
    let mut counts = [0; 2];
    for line in include_str!("discount.tsv").lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let old = word(fields[0]);
        let discount = f64::from_bits(word(fields[2]));
        let improves = fields[3] == "1";
        let active = word(fields[4]);
        for lane in 0..4 {
            // Isolate the benefit bit, then force admission via another
            // lane to observe the stored minimum even for rejected inputs.
            for force in [false, true] {
                let other = (lane + 1) % 4;
                let mut fees = ["0"; 4];
                fees[lane] = fields[1];
                if force {
                    fees[other] = "-1";
                }
                let mut base = [0.; 4];
                base[lane] = f64::from_bits(old);
                let requested = fees.map(|s| s.parse::<f64>().unwrap());
                let mut state = State {
                    disabled: 0,
                    default_rates: base,
                    templates: vec![requested],
                    alternatives: vec![],
                    // Unordered thresholds pass. Stop at the first value
                    // above volume zero even if a later row would pass.
                    discounts: vec![
                        [f64::NAN, 0.125],
                        [-0., 0.25],
                        [f64::NAN, discount],
                        [f64::from_bits(1), 0.75],
                        [0., 0.875],
                    ],
                    users: Default::default(),
                };
                let outcome = start(&mut state, owner, now, fees, &[child]);
                let admit = force || improves;
                counts[usize::from(admit)] += 1;
                assert_eq!(
                    outcome,
                    Outcome::Status(if admit { 0x1a2 } else { 0x14b }),
                    "{line} lane {lane} force {force}"
                );
                if !admit {
                    assert!(state.users.is_empty());
                    continue;
                }
                let mut expected = [0; 4];
                expected[lane] = active;
                if force {
                    expected[other] = (-1f64).to_bits();
                }
                assert_eq!(state.users.len(), 2);
                for key in [owner, child] {
                    let trial = state.users[&key].custom.as_ref().unwrap();
                    assert_eq!(
                        trial.active.map(f64::to_bits),
                        expected,
                        "{line} lane {lane}"
                    );
                    assert_eq!(trial.original.map(f64::to_bits), base.map(f64::to_bits));
                    assert_eq!(
                        trial.requested.map(f64::to_bits),
                        requested.map(f64::to_bits)
                    );
                    assert_eq!(trial.end.unwrap().ce_days(), now.ce_days() + 14);
                }
            }
        }
    }
    assert_eq!(counts, [56, 120]);
}
