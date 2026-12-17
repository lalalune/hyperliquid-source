use action_dispatch::reply::quantity_text;

#[test]
fn rounded_negative_zero_returns_a_compact_replacement() {
    // The nearest binary64 to 5e-11 lies just above the decimal midpoint.
    let above = 5e-11_f64;
    let below = f64::from_bits(above.to_bits() - 1);
    for value in [-0.0, -f64::MIN_POSITIVE, -below] {
        let text = quantity_text(value);
        assert_eq!(text, "0.0");
        assert_eq!(text.capacity(), 3, "{value:?}");
    }
    assert_eq!(quantity_text(-above), "-0.0000000001");
    for value in [0.0, below] {
        let text = quantity_text(value);
        assert_eq!(text, "0.0");
        assert!(text.capacity() >= "0.0000000000".len());
    }
}

#[test]
fn writer_text_and_free_size_match_node_115() {
    let vectors = include_str!(
        "../../../research/work-items/RE-010-node115-part-action-dispatch-11-proof/vectors.tsv"
    );
    assert_eq!(vectors.lines().count(), 12);
    for row in vectors.lines() {
        let mut fields = row.split('\t');
        let bits = u64::from_str_radix(fields.next().unwrap(), 16).unwrap();
        let wire = fields.next().unwrap();
        let capacity: usize = fields.next().unwrap().parse().unwrap();
        let text = quantity_text(f64::from_bits(bits));
        assert_eq!(serde_json::to_string(&text).unwrap(), wire, "{bits:x}");
        assert_eq!(text.capacity(), capacity, "{bits:x}");
    }
}
