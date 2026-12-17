// RE-004 #3913. Borrowed MessagePack writer at node #115 0x2739c90.
// The token collection's type parameters and time units are not established.

/// The field order in memory differs from the serialized order.
#[repr(C)]
pub struct ReferrerEntry<Tokens, Amount, Address> {
    pub tokens: Tokens,
    pub vlm: Amount,
    pub fees: Amount,
    pub reward: Amount,
    pub time: u64,
    pub user: Address,
}

/// The three quantity fields share the same ten-place formatting and
/// negative-zero handling at #115 0x44a61d0.
#[inline(always)]
pub fn referral_quantity(value: f64) -> String {
    let mut text = format!("{value:.10}");
    while text.ends_with("0") && !text.ends_with(".0") {
        text.pop();
    }
    if text == "-0.0" {
        "0.0".to_owned()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::referral_quantity;

    #[test]
    fn quantity_precision_and_zero() {
        for (x, expected) in [
            (12.5, "12.5"),
            (1., "1.0"),
            (-0., "0.0"),
            (-0.00000000001, "0.0"),
            (-0.0000000001, "-0.0000000001"),
            (1.23456789016, "1.2345678902"),
        ] {
            assert_eq!(referral_quantity(x), expected);
        }
    }
}
