// SPDX-License-Identifier: MIT
//! Regression: exercising an empty input must not panic.

#[test]
fn exercise_accepts_an_empty_input() {
    token_genesis_ser::exercise_all(&[]);
    token_genesis_ser::exercise_all(&[7]);
}
