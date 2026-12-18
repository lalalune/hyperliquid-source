// Independently authored from #115 static observations. MIT.
#[no_mangle]
#[inline(never)]
pub fn recovered_amount(value: f64) -> String {
    let mut text = format!("{value:.10}");
    while text.ends_with("0") && !text.ends_with(".0") {
        text.truncate(text.len() - 1);
    }
    if text == "-0.0" { "0.0".to_owned() } else { text }
}
