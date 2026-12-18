use node115_assets::name_amount::merge_named_amounts as merge;

#[test]
fn lookup_branch_and_signed_zero() {
    for (a, b, lookup) in [(1.0, 9.0, false), (0.0, 0.0, false),
        (0.0, -0.0, true), (-1.0, 2.0, true), (f64::NAN, 1.0, true),
        (f64::NAN, 0.0, false)] {
        let mut called = false;
        let out = merge(a, b, 0.0, "old".into(), "other".into(), || {
            called = true; "resolved".into()
        });
        assert_eq!(called, lookup);
        assert_eq!(out.name, if lookup { "resolved" } else { "old" });
        assert_eq!(out.amount.to_bits(), (if a > 0.0 { a } else { b }).to_bits());
    }
}

#[test]
fn special_name_precedes_equality_and_replacement() {
    for extra in [1.0, -0.0, f64::INFINITY, f64::from_bits(0x7ff8000000000001)] {
        let out = merge(2.0, 0.0, extra, "HYPE".into(), "HYPE".into(), || panic!());
        assert_eq!(out.amount, 2.0);
        assert_eq!(out.separate.to_bits(), extra.to_bits());
    }
    for name in ["hype", "HYPE\0", "HYPEX", "HYP", ""] {
        let out = merge(2.0, 0.0, 3.0, name.into(), name.into(), || panic!());
        assert_eq!((out.amount, out.separate), (5.0, 0.0));
    }
}

#[test]
fn equality_replacement_and_discard() {
    let out = merge(0.0, 0.0, 3.0, "old".into(), "new".into(), || panic!());
    assert_eq!((out.name.as_str(), out.amount, out.separate), ("new", 3.0, 0.0));
    let out = merge(0.0, -0.0, 3.0, "unused".into(), "new".into(), || "old".into());
    assert_eq!(out.name, "old");
    assert_eq!(out.amount.to_bits(), (-0.0f64).to_bits());
    let out = merge(2.0, 0.0, 3.0, "old".into(), "new".into(), || panic!());
    assert_eq!((out.name.as_str(), out.amount, out.separate), ("old", 2.0, 0.0));
}
