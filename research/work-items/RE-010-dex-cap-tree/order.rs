// Rust layout probe. Static text follows src/action-wire/src/error_display/nested.rs.
// Numeric and string payloads follow the templates checked by order.py.
pub enum S {
    V0,
    V1(Price),
    V2(Price, String),
    V3,
    V4,
    V5,
    V6(Price, Price),
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
}
impl Display for S {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            S::V0 => f.write_str("Price must be divisible by tick size."),
            S::V1(x) => write!(f, "Order must have minimum value of ${}.", x),
            S::V2(x, asset) => write!(f, "Order must have minimum value of {} {}.", x, asset),
            S::V3 => f.write_str("Insufficient margin to place order."),
            S::V4 => f.write_str("Order would exceed maximum position size for current leverage. Reduce leverage to increase maximum position size."),
            S::V5 => f.write_str("Reduce only order would increase position."),
            S::V6(bid, ask) => {
                let (x, y) = (bid, ask);
                write!(f, "Post only order would have immediately matched, bbo was {}@{}.", x, y)
            }
            S::V7 => f.write_str("Post only order would have immediately matched."),
            S::V8 => f.write_str("Order could not immediately match against any resting orders."),
            S::V9 => f.write_str("Invalid TP/SL price."),
            S::V10 => f.write_str("No liquidity available for market order."),
            S::V11 => f.write_str("Cannot increase position when open interest is at cap."),
            S::V12 => f.write_str("Cannot flip position when open interest is at cap."),
            S::V13 => write!(f, "Cannot place order {} more aggressive than oracle when open interest is at cap.", 0.01f64),
            S::V14 => f.write_str("Open interest is increasing too quickly. Try again in a few seconds."),
            S::V15 => f.write_str("Asset open interest is at cap."),
            S::V16 => f.write_str("Asset size-denominated open interest is at cap."),
            S::V17 => f.write_str("Perp DEX open interest is at cap."),
            S::V18 => f.write_str("Insufficient spot balance"),
            S::V19 => f.write_str("Price too far from oracle"),
            S::V20 => f.write_str("Outcome has been settled"),
            S::V21 => f.write_str("Cross margin currently only supports reduce-only orders"),
            S::V22 => f.write_str("Cross margin disabled"),
            S::V23 => f.write_str("Halted"),
            S::V24 => f.write_str("Too many open orders"),
            S::V25 => f.write_str("Invalid priority rate for order"),
            S::V26 => f.write_str("Priority ALO orders cannot be reduce only."),
        }
    }
}
#[repr(transparent)]
pub struct Price(f64);
impl Display for Price {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
const _: () = assert!(std::mem::size_of::<S>() == 32);
