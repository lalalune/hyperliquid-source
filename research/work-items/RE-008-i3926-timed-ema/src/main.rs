// SPDX-License-Identifier: MIT
fn main() {
    std::hint::black_box(cons::ema::TimedEma::observe as fn(&mut _, _, _, _));
}
