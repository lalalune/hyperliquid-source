use std::fmt::{Formatter, Result};
pub enum Order {
    Tick,
    Minimum(Price),
    Denominated(Price, String),
    Margin,
    Position,
    Reduce,
    Bbo(Price, Price),
    PostOnly,
    Ioc,
    Trigger,
    Liquidity,
    Increase,
    Flip,
    Aggressive,
    Rate,
    AssetCap,
    SizeCap,
    DexCap,
    Balance,
    Oracle,
    Settled,
    Cross,
    Disabled,
    Halted,
    Count,
    Priority,
    PriorityReduce,
}
#[no_mangle]
#[inline(never)]
pub fn order(x: &Order, f: &mut Formatter) -> Result {
    use Order::*;
    match x {
        Tick => f.write_str("Price must be divisible by tick size."),
        Minimum(min) => write!(f, "Order must have minimum value of ${min}."),
        Denominated(min, unit) => write!(f, "Order must have minimum value of {min} {unit}."),
        Margin => f.write_str("Insufficient margin to place order."),
        Position => f.write_str("Order would exceed maximum position size for current leverage. Reduce leverage to increase maximum position size."),
        Reduce => f.write_str("Reduce only order would increase position."),
        #[cfg(direct)]
        Bbo(bid, ask) => write!(f, "Post only order would have immediately matched, bbo was {bid}@{ask}."),
        #[cfg(not(direct))]
        Bbo(bid, ask) => best(f, bid, ask),
        PostOnly => f.write_str("Post only order would have immediately matched."),
        Ioc => f.write_str("Order could not immediately match against any resting orders."),
        Trigger => f.write_str("Invalid TP/SL price."),
        Liquidity => f.write_str("No liquidity available for market order."),
        Increase => f.write_str("Cannot increase position when open interest is at cap."),
        Flip => f.write_str("Cannot flip position when open interest is at cap."),
        Aggressive => write!(f, "Cannot place order {} more aggressive than oracle when open interest is at cap.", 0.01f64),
        Rate => f.write_str("Open interest is increasing too quickly. Try again in a few seconds."),
        AssetCap => f.write_str("Asset open interest is at cap."),
        SizeCap => f.write_str("Asset size-denominated open interest is at cap."),
        DexCap => f.write_str("Perp DEX open interest is at cap."),
        Balance => f.write_str("Insufficient spot balance"),
        Oracle => f.write_str("Price too far from oracle"),
        Settled => f.write_str("Outcome has been settled"),
        Cross => f.write_str("Cross margin currently only supports reduce-only orders"),
        Disabled => f.write_str("Cross margin disabled"),
        Halted => f.write_str("Halted"),
        Count => f.write_str("Too many open orders"),
        Priority => f.write_str("Invalid priority rate for order"),
        PriorityReduce => f.write_str("Priority ALO orders cannot be reduce only."),
    }
}

#[repr(transparent)]
pub struct Price(f64);
impl std::fmt::Display for Price {
    fn fmt(&self, f: &mut Formatter) -> Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(not(direct))]
#[inline(always)]
fn best(f: &mut Formatter, bid: &Price, ask: &Price) -> Result {
    write!(f, "Post only order would have immediately matched, bbo was {bid}@{ask}.")
}
