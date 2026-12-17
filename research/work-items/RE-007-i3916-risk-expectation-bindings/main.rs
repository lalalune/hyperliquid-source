// SPDX-License-Identifier: MIT
use core::fmt::Display;
use risk_expectation_bindings::UserStateExpectation;
fn main() {
    std::hint::black_box(<UserStateExpectation as Display>::fmt as
        fn(&UserStateExpectation, &mut core::fmt::Formatter<'_>) -> core::fmt::Result);
}
