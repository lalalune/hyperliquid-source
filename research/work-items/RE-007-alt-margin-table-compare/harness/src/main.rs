//! Keeps the compared functions alive through ThinLTO. Never compared itself.
use node115_alt_trading_first_party::margin_table::{LeverageChange, MarginTable};
use std::hint::black_box;

fn main() {
    black_box(MarginTable::compare_leverage as fn(&_, &_) -> LeverageChange);
    black_box(MarginTable::first_tier as fn(&_) -> &_);
}
