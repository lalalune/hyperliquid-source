use action_wire::{
    eip712::ChainSelector, error_display::ACTION_SUCCESS_TAG, nonce_set::NonceRing, replay::*,
    ActionContext,
};

#[test]
fn all_weight_arms_and_overflow_paths() {
    let mut count = 0;
    for line in
        include_str!("../../../research/work-items/RE-005-node115-action-signing/weights.tsv")
            .lines()
            .skip(1)
    {
        let data: Vec<u64> = line.split('\t').map(|n| n.parse().unwrap()).collect();
        let [index, n, second, hip, niche, w] = data[..] else {
            panic!()
        };
        let mut raw = [0u8; 72];
        raw[..8].copy_from_slice(&(index + 0x86).to_le_bytes());
        raw[24..32].copy_from_slice(&n.to_le_bytes());
        if index == 24 {
            raw[32..40].copy_from_slice(&n.to_le_bytes());
            raw[64..].copy_from_slice(&second.to_le_bytes());
        }
        if index == 68 {
            raw[8] = hip as u8;
            if niche != 5 {
                raw[16..24].copy_from_slice(&((1u64 << 63) + niche).to_le_bytes());
            }
            for i in 0..3 {
                raw[32 + i * 8..40 + i * 8].copy_from_slice(&(n + i as u64).to_le_bytes());
            }
        }
        let inner = (index == 52).then(|| ActionWeight::from_count(second));
        assert_eq!(
            ActionWeight::from_record(&raw, inner).unwrap().get(),
            w,
            "{line}"
        );
        count += 1;
    }
    assert_eq!(count, 168);
    assert_eq!(ActionWeight::from_record(&[0; 7], None), None);
    assert_eq!(
        ActionWeight::from_record(&0xbau64.to_le_bytes(), None),
        None
    );
    assert_eq!(
        ActionWeight::from_record(&0xe2u64.to_le_bytes(), None),
        None
    );
}

#[test]
fn expiry_follows_nonce_admission_in_both_callers() {
    let clock = BlockClock {
        date: (2026 << 13) | 0x13,
        seconds: 1,
        nanos: 123456789,
    };
    assert_eq!(clock.millis(), 1767225601123);
    let mut count = 0;
    for line in
        include_str!("../../../research/work-items/RE-005-node115-action-signing/expiry.tsv")
            .lines()
            .skip(1)
    {
        let row: Vec<_> = line.split('\t').collect();
        let num = |i: usize| row[i].parse::<u64>().unwrap();
        let context = ActionContext {
            chain: ChainSelector::Mainnet,
            nonce: num(1),
            vault_address: None,
            expires_after: (row[2] != "None").then(|| num(2)),
        };
        let mut ring = NonceRing::from_deserialized(if num(7) == 1 {
            vec![context.nonce]
        } else {
            vec![]
        })
        .unwrap();
        let mut usage = ExpiryUsage {
            weight: num(4),
            last_charge: None,
        };
        let mut counters = ReplayCounters {
            attempts: num(5),
            admitted: num(6),
        };
        let mut gate = ReplayAdmission {
            counters: &mut counters,
            ring: &mut ring,
            signer: [0x77; 20],
            usage: &mut usage,
        };
        let status = gate
            .admit(&context, clock, ActionWeight::from_count(num(3)))
            .map_or_else(ReplayError::tag, |()| ACTION_SUCCESS_TAG);
        assert_eq!(
            status,
            u16::from_str_radix(&row[8][2..], 16).unwrap(),
            "{line}"
        );
        assert_eq!((counters.attempts, counters.admitted), (num(9), num(10)));
        assert_eq!(ring.len() as u64, num(11));
        assert!(ring.iter().all(|n| n == context.nonce));
        // expiry.tsv stops at the ordinary branch, before its charge; that
        // charge is checked by the next test.
        let (weight, stamped) = if status == ACTION_SUCCESS_TAG {
            (num(4).saturating_add(num(3).max(1)), true)
        } else {
            (num(12), num(13) == 1)
        };
        assert_eq!(usage.weight, weight);
        assert_eq!(usage.last_charge, stamped.then_some(clock));
        count += 1;
    }
    assert_eq!(count, 20);
}

/// Rows from the #115 emulation of the ordinary branch through the dispatch
/// call. A present row is charged in place; a vacant one starts from zero.
#[test]
fn ordinary_actions_charge_their_weight_before_dispatch() {
    let clock = BlockClock {
        date: (2026 << 13) | 0x13,
        seconds: 1,
        nanos: 123456789,
    };
    let now = clock.millis();
    let mut count = 0;
    for line in include_str!(
        "../../../research/work-items/RE-012-i11361-action-usage-charge/ordinary.tsv"
    )
    .lines()
    .skip(1)
    {
        let row: Vec<_> = line.split('\t').collect();
        let num = |i: usize| row[i].parse::<u64>().unwrap();
        let context = ActionContext {
            chain: ChainSelector::Mainnet,
            nonce: now,
            vault_address: None,
            expires_after: (row[1] != "None").then(|| num(1)),
        };
        let mut ring = NonceRing::from_deserialized(vec![]).unwrap();
        let mut usage = ExpiryUsage {
            weight: if num(4) == 1 { num(3) } else { 0 },
            last_charge: None,
        };
        let mut counters = ReplayCounters {
            attempts: 3,
            admitted: 2,
        };
        let result = ReplayAdmission {
            counters: &mut counters,
            ring: &mut ring,
            signer: [0x77; 20],
            usage: &mut usage,
        }
        .admit(&context, clock, ActionWeight::from_count(num(2)));
        match row[5] {
            "dispatch" => assert_eq!(result, Ok(()), "{line}"),
            "error" => assert_eq!(result.map_err(ReplayError::tag), Err(0xd0), "{line}"),
            other => panic!("{other}"),
        }
        assert_eq!(usage.weight, num(7), "{line}");
        assert_eq!(usage.last_charge, (num(8) == 1).then_some(clock), "{line}");
        count += 1;
    }
    assert_eq!(count, 26);
}
