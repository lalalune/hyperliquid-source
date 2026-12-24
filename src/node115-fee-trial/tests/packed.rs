// RE-004 #3913. The two native pairs feed the same two stores in each record.
// See RE-008-node115-fee-trial-source/packed-writes for the target checks.
#![cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;
use node115_fee_trial::{start, Date, Outcome, State};

fn reference(old: [f64; 4], request: [f64; 4], discount: f64) -> (usize, [u64; 4]) {
    let mut active = [0.; 4];
    // SAFETY: SSE2 is baseline on x86-64. Each unaligned access covers
    // exactly two doubles, starting at element zero or two.
    let mask = unsafe {
        let zero = _mm_setzero_pd();
        let factor = _mm_set1_pd(1. - discount);
        let mut gains = [zero; 2];
        for (pair, gain) in gains.iter_mut().enumerate() {
            let i = pair * 2;
            let base = _mm_loadu_pd(old.as_ptr().add(i));
            let rate = _mm_loadu_pd(request.as_ptr().add(i));
            let pos = _mm_cmplt_pd(zero, rate);
            let adjusted = _mm_or_pd(
                _mm_and_pd(pos, _mm_mul_pd(rate, factor)),
                _mm_andnot_pd(pos, rate),
            );
            *gain = _mm_cmpneq_pd(_mm_max_pd(_mm_sub_pd(base, adjusted), zero), zero);
            let nan = _mm_cmpunord_pd(adjusted, adjusted);
            let chosen = _mm_or_pd(
                _mm_and_pd(nan, base),
                _mm_andnot_pd(nan, _mm_min_pd(base, adjusted)),
            );
            _mm_storeu_pd(active.as_mut_ptr().add(i), chosen);
        }
        _mm_movemask_ps(_mm_shuffle_ps::<0x88>(
            _mm_castpd_ps(gains[0]),
            _mm_castpd_ps(gains[1]),
        ))
    };
    (mask as usize, active.map(f64::to_bits))
}

#[test]
fn packed_benefit_and_record_order() {
    let owner = [1; 20];
    let child = [2; 20];
    let now = Date::from_ce_days(719163).unwrap();
    let mut seen = [0; 16];
    let mut restored = [0; 4];
    let snan = f64::from_bits(0xfff0_0000_0000_1234);
    for discount in [0., 0.5, 1., 1.5, snan] {
        let mut fees = ["2", "-1", "4", "0"];
        for rotation in 0..4 {
            fees.rotate_left(1);
            let request = fees.map(|s| s.parse::<f64>().unwrap());
            for code in 0..256 {
                let old = core::array::from_fn(|i| {
                    [-8., 8., -0., f64::from_bits(snan.to_bits() + i as u64)]
                        [(code >> (2 * i)) & 3usize]
                });
                let (mask, expected) = reference(old, request, discount);
                seen[mask] += 1;
                let mut state = State {
                    disabled: 0,
                    default_rates: old,
                    templates: vec![request],
                    alternatives: vec![],
                    discounts: vec![[0., discount]],
                    users: Default::default(),
                };
                let result = start(&mut state, owner, now, fees, &[child, owner, child]);
                if mask == 0 {
                    assert_eq!(result, Outcome::Status(0x14b));
                    assert!(state.users.is_empty());
                    continue;
                }
                assert_eq!(result, Outcome::Status(0x1a2));
                assert_eq!(state.users.len(), 2);
                for key in [owner, child] {
                    let t = state.users[&key].custom.as_ref().unwrap();
                    assert_eq!(
                        t.active.map(f64::to_bits),
                        expected,
                        "{code} {rotation} {mask}"
                    );
                    assert_eq!(t.original.map(f64::to_bits), old.map(f64::to_bits));
                    assert_eq!(t.requested.map(f64::to_bits), request.map(f64::to_bits));
                    assert_eq!(t.tail, 1.);
                    assert_eq!(t.volume, 0.);
                    assert_eq!(t.end.unwrap().ce_days(), now.ce_days() + 14);
                }
                for i in 0..4 {
                    if old[i].is_nan() && discount.is_nan() && request[i] > 0. {
                        assert_eq!(expected[i], old[i].to_bits());
                        restored[i] += 1;
                    }
                }
            }
        }
    }
    println!("masks {seen:?} restored {restored:?}");
    assert!(seen.iter().all(|&n| n > 0));
    assert!(restored.iter().all(|&n| n > 0));
}
