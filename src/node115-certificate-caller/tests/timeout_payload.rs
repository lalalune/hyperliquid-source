use node115_certificate_caller::{TimeoutAllocationFailure, TimeoutRow};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

#[test]
fn release_observes_commit_or_original_slot() {
    let row = TimeoutRow {
        key: std::array::from_fn(|i| 32 + i as u8),
        value: 0x1f1e1d1c1b1a1918,
        signature: [0xab; 65],
    };
    for (case, expected) in [
        ("null", 128),
        ("unwind", 128),
        ("zero", 9),
        ("one", 46),
        ("high", 46),
    ] {
        let mut slot = std::array::from_fn(|i| 128 + i as u8);
        let mut wanted = slot;
        wanted[0] = expected;
        let mut calls = 0;
        let mut releases = Vec::new();
        let result = catch_unwind(AssertUnwindSafe(|| {
            row.replay_timeout_payload(
                &mut slot,
                [0x0706050403020100, 0x0f0e0d0c0b0a0908],
                0x1716151413121110,
                (case != "null").then_some([0xa5; 56]),
                |variant, bytes, key, signature| {
                    calls += 1;
                    assert_eq!(variant, 2);
                    assert_eq!(key, &row.key);
                    assert_eq!(signature, &row.signature);
                    assert_eq!(
                        bytes,
                        &std::array::from_fn(|i| if i < 52 { i as u8 } else { 0xa5 })
                    );
                    match case {
                        "unwind" => resume_unwind(Box::new(731u32)),
                        "zero" => 0,
                        "one" => 1,
                        "high" => 0x80,
                        _ => unreachable!(),
                    }
                },
                |bytes, out, flag| releases.push((*bytes, *out, flag)),
            )
        }));
        match case {
            "null" => assert_eq!(
                result.unwrap(),
                Err(TimeoutAllocationFailure {
                    alignment: 8,
                    size: 56
                })
            ),
            "unwind" => assert_eq!(*result.unwrap_err().downcast::<u32>().unwrap(), 731),
            _ => result.unwrap().unwrap(),
        }
        assert_eq!(calls, usize::from(case != "null"));
        assert_eq!(releases.len(), calls);
        for (bytes, out, flag) in &releases {
            assert_eq!(*out, wanted);
            assert_eq!(*flag, 0);
            assert_eq!(
                *bytes,
                std::array::from_fn(|i| if i < 52 { i as u8 } else { 0xa5 })
            );
        }
        assert_eq!(slot, wanted);
        println!(
            "row {case} calls={calls} releases={} tag={}",
            releases.len(),
            slot[0]
        );
    }
}
