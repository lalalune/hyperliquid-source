//! Decision projection of node #115 0x54e5da0..0x54e5f87.
//! Names and units are inferred. The token-name resolver is an explicit
//! dependency; its physical metadata layout and unwind path are not modeled.

#[derive(Debug, PartialEq)]
pub struct NamedAmounts {
    pub name: String,
    pub amount: f64,
    pub separate: f64,
}

/// Merge the observed name/amount inputs. Positive zero is tested by bits:
/// negative zero deliberately follows the nonzero branch, as do NaNs.
/// `preferred > 0` is an ordered floating-point comparison.
#[inline(never)]
pub fn merge_named_amounts(
    preferred: f64,
    amount: f64,
    extra: f64,
    name: String,
    incoming: String,
    resolve_name: impl FnOnce() -> String,
) -> NamedAmounts {
    let (name, amount) = if preferred > 0.0 {
        (name, preferred)
    } else if amount.to_bits() == 0 {
        (name, amount)
    } else {
        (resolve_name(), amount)
    };
    if extra.to_bits() == 0 || incoming == "HYPE" {
        NamedAmounts { name, amount, separate: extra }
    } else if name == incoming {
        NamedAmounts { name, amount: amount + extra, separate: 0.0 }
    } else if amount.to_bits() == 0 {
        NamedAmounts { name: incoming, amount: extra, separate: 0.0 }
    } else {
        NamedAmounts { name, amount, separate: 0.0 }
    }
}
