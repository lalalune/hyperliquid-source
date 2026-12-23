// Adapted from RE-012-i3921-info-api-rebuild-amount-body/amount.rs (MIT).
#[no_mangle]
#[inline(never)]
pub fn format_amount(value: f64) -> String {
    let mut text = format!("{value:.10}");
    if text.is_empty() {
        return text;
    }
    while text.ends_with("0") && (text.len() == 1 || !text.ends_with(".0")) {
        text.truncate(text.len() - 1);
    }
    if text == "-0.0" {
        "0.0".to_owned()
    } else {
        text
    }
}
pub struct AmountView(pub f64);
impl serde::Serialize for AmountView {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(&format_amount(self.0)) }
}
