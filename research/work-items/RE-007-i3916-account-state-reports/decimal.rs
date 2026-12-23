//! Finite amounts as in src/node115-position-integer/clearinghouse_json.rs.
//! The decimal conversion is an external call in the comparison.
#[inline(never)]
pub fn decimal(value: f64) -> String {
    let text = format!("{value:.10}");
    let trimmed = text.trim_end_matches('0');
    let x = if trimmed == "-0." { "0." } else { trimmed };
    if x.ends_with('.') {
        format!("{x}0")
    } else {
        x.to_owned()
    }
}
