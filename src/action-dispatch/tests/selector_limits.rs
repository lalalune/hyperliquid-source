//! RE-010-node115-selector-limits, checked against the five selector FDEs.
use action_dispatch::{
    dispatch::Rows,
    limits::{select_batch, TooLong, TransferFields, LENGTH_ERROR},
};
use std::ptr;

#[test]
fn batch_limit_keeps_the_input_header_and_checks_before_collecting() {
    assert_eq!(LENGTH_ERROR, 0x158);
    for len in [0, 1, 9999, 10_000, 10_001, 10_002] {
        let mut items = Vec::with_capacity(10_003);
        items.extend(0..len);
        let rows = Rows(items);
        let ctx = 19;
        let output: Result<_, TooLong<'_, Rows<usize>>> =
            select_batch(&rows, &ctx, |(iter, env)| {
                assert!(ptr::eq(env, &ctx));
                assert!(len <= 10_000);
                assert!(iter.copied().eq(0..len));
                Ok(len)
            });
        match output {
            Ok(count) => assert_eq!(count, len),
            Err(TooLong(header)) => {
                assert!(len > 10_000);
                assert!(ptr::eq(header, &rows));
            }
        }
    }
}

fn fields(from: String, to: String, token: String) -> TransferFields {
    TransferFields {
        prefix: [0; 3],
        from,
        to,
        token,
    }
}

#[test]
fn transfer_checks_all_utf8_byte_lengths_in_address_order() {
    let ctx = [9; 8];
    for mask in 0..8 {
        let string = |bit| {
            let mut s = "é".repeat(50);
            if mask & bit != 0 {
                s.push('x');
            }
            s
        };
        let args = fields(string(1), string(2), string(4));
        let output: Result<_, TooLong<'_, String>> = args.select(&ctx, |env, from, to, token| {
            assert_eq!(mask, 0);
            assert!(ptr::eq(env, &ctx));
            assert!(ptr::eq(from, args.from.as_str()));
            assert!(ptr::eq(to, args.to.as_str()));
            assert!(ptr::eq(token, args.token.as_str()));
            Ok(7)
        });
        match output {
            Ok(n) => assert_eq!((mask, n), (0, 7)),
            Err(TooLong(header)) => {
                let first = [&args.from, &args.to, &args.token]
                    .into_iter()
                    .find(|s| s.len() > 100)
                    .unwrap();
                assert!(ptr::eq(header, first));
            }
        }
    }
}

#[test]
fn valid_transfer_propagates_the_resolver_error_without_reordering_names() {
    enum Rejection {
        TooLong,
        Missing,
    }
    impl From<TooLong<'_, String>> for Rejection {
        fn from(_: TooLong<'_, String>) -> Self {
            Self::TooLong
        }
    }
    let args = fields("spot".into(), String::new(), "TOKEN".into());
    let out = args.select(&(), |_, from, to, token| {
        assert_eq!((from, to, token), ("spot", "", "TOKEN"));
        Err::<(), _>(Rejection::Missing)
    });
    assert!(matches!(out, Err(Rejection::Missing)));
}
