use node115_claim_rewards::*;

fn context() -> LabelContext<()> {
    LabelContext {
        before_tokens: [0; 3],
        tokens: ["override", "λ", ""]
            .map(|name| TokenLabel {
                before_name: [0; 6],
                name: name.into(),
                after_name: [0; 34],
            })
            .into(),
        after_tokens: [0; 3],
        book: (),
    }
}

#[test]
fn resolved_side_precedes_default_and_saturates() {
    for (id, second, expected) in [
        (0, false, "+0"),
        (0, true, "+1"),
        (u64::MAX / 10, true, "+18446744073709551611"),
        (u64::MAX / 10 + 1, false, "+18446744073709551615"),
        (u64::MAX, true, "+18446744073709551615"),
    ] {
        assert_eq!(
            event_label(0, &context(), |_, _| Ok::<_, ()>(Some((id, second)))),
            expected
        );
    }
}

#[test]
fn fallback_owns_name_and_ignores_lookup_error() {
    let mut ctx = context();
    assert_eq!(event_label(0, &ctx, |_, _| Err(4)), "USDC");
    assert_eq!(event_label(2, &ctx, |_, _| Ok::<_, ()>(None)), "");
    let name = event_label(1, &ctx, |_, key| {
        assert_eq!(key, 1);
        Err(2)
    });
    ctx.tokens[1].name.clear();
    assert_eq!(name, "λ");
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn missing_fallback_row() {
    event_label(3, &context(), |_, _| Err(4));
}
