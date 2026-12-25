// SPDX-License-Identifier: MIT
// Compiled inside the original probe's checks module. Only valid Rust
// vectors go through this native replay. Allocator faults stay interpreted.
#[test]
fn owned_quote_replay() {
    let fixtures = std::fs::read_to_string("work/i3913-step2-b/normal.tsv").unwrap();
    let (mut returns, mut panics, mut allocator_cases) = (0, 0, 0);
    for (i, text) in fixtures.lines().enumerate() {
        let fields: Vec<_> = text.split('\t').collect();
        let n = |j: usize| fields[j].parse::<u64>().unwrap();
        let f = |j: usize| fields[j].parse::<f64>().unwrap();
        if fields[25] == "stop" && fields[26] == "handle_error" {
            allocator_cases += 1;
            continue;
        }
        let mut t = tracker();
        t.rates = [f(7), f(8), 0., 0.];
        t.rate = f(14);
        t.spot_fraction = f(15);
        let user = Address([n(0) as u8; 20]);
        let other = Address([n(1) as u8; 20]);
        let owner = Address([8; 20]);
        let state = (n(6) != 0).then(|| State {
            rates: t.rates,
            staked: f(11),
            previous: [f(9), f(10), 0., 0.],
            trial: NonZeroU32::new((n(6) == 2) as u32),
            scale: f(13),
            ..State::default()
        });
        t.users
            .insert(user, row(state, (n(1) != 0).then_some(other), n(3), false));
        for (addr, level) in [(other, f(12)), (owner, f(20))] {
            let s = State {
                staked: level,
                ..State::default()
            };
            t.users.insert(addr, row(Some(s), None, 0, false));
        }
        let len = n(22) as usize;
        let cap = if i >= 41 { 16 } else { len };
        let mut shares = Vec::with_capacity(cap);
        for index in 0..len {
            let byte = 0x20 + index as u8;
            let lane = u64::from_le_bytes([byte; 8]);
            shares.push([
                1000 + index as u64,
                lane,
                lane,
                (lane & 0xffff_ffff) | 0x5c5c_5c5c_0000_0000,
            ]);
        }
        let original = shares.clone();
        let order = Builder {
            address: owner,
            amount: n(19),
            shares,
        };
        let req = Request {
            user,
            notional: fields[2].parse::<i64>().unwrap() as u64,
            cross: n(4) != 0,
            mode: n(5) as u8,
            multiplier: (n(21) != 0).then(|| f(16)),
            reduced: n(17) != 0,
            builder: (n(18) != 0).then_some(&order),
        };
        if fields[25] == "stop" {
            assert_eq!(fields[26], "unwrap_failed");
            assert!(std::panic::catch_unwind(|| t.perp_quote(&req)).is_err());
            panics += 1;
            continue;
        }
        let mut result = t.perp_quote(&req);
        assert_eq!(
            result,
            Quote {
                debit: n(25),
                rebate: n(26),
                trial: n(27),
                split: [fields[28].parse().unwrap(), fields[29].parse().unwrap()],
                referral: (n(30) == 1).then(|| Credit {
                    recipient: other,
                    amount: n(31)
                }),
                builder: (n(32) == 1).then(|| Builder {
                    address: owner,
                    amount: n(33),
                    shares: original.clone(),
                }),
            },
            "fixture {i}"
        );
        if let Some(clone) = &mut result.builder {
            assert_eq!(n(34), 1);
            assert_eq!(clone.shares.capacity(), len);
            if len != 0 {
                assert_ne!(clone.shares.as_ptr(), order.shares.as_ptr());
                clone.shares[0][0] ^= 1;
            }
        }
        drop(result);
        assert_eq!(order.shares, original);
        assert_eq!(order.shares.capacity(), cap);
        returns += 1;
    }
    assert_eq!((returns, panics, allocator_cases), (49, 3, 4));
}
