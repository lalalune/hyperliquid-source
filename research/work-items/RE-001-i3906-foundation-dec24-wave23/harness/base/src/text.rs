//! Text.
/// Text helpers sharing the trimmed split.
#[inline(never)]
pub fn words(text: &str) -> usize {
    text.trim().split(' ').count()
}

#[inline(never)]
pub fn summary(items: &[String]) -> String {
    let mut text = String::new();
    for item in items {
        text = format!("{} {}", text, item.trim());
    }
    text.trim().to_owned()
}
