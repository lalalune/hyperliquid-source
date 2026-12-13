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
        assert_eq!(usage.weight, num(12));
        assert_eq!(usage.last_charge, (num(13) == 1).then_some(clock));
        count += 1;
    }
    assert_eq!(count, 20);
}
