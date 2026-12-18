// MIT. Variant B forwards a copied pair of words to the leaf writer.
#[inline(always)]
fn fee(value: &u128, sink: &mut Writer) -> Status {
    big(&[*value as u64, (*value >> 64) as u64], sink)
}

#[inline(never)]
fn big(words: &[u64; 2], sink: &mut Writer) -> Status {
    let value = u128::from(words[0]) | (u128::from(words[1]) << 64);
    Ok(sink.emit(format!("u128:{value}"))?)
}

#[cfg(test)]
#[test]
fn both_fee_words() {
    let mut trace = Trace::default();
    let mut w = Writer {
        bytes: Vec::new(),
        named: false,
        human: false,
        depth: 0,
        out: &mut trace,
    };
    for n in [0, 1, u64::MAX as u128, 1 << 64, u128::MAX] {
        fee(&n, &mut w).unwrap();
        assert_eq!(w.out.events.last().unwrap(), &format!("u128:{n}"));
    }
}
