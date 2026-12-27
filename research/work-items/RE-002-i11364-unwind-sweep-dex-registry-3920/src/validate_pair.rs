// SPDX-License-Identifier: MIT
// Compiled in the text module of RE-007-i3920-vote-number-text.
#[inline(never)]
pub fn validate_pair(a: String, b: String) -> Result<(String, String), Error> {
    Ok((number_text(a)?, number_text(b)?))
}
