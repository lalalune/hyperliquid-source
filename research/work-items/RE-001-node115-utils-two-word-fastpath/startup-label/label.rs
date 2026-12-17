use std::sync::LazyLock;
static NAME: LazyLock<String> = LazyLock::new(|| match std::env::current_exe() {
    Ok(p) => p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_owned(),
    Err(_) => String::new(),
});
#[no_mangle]
pub fn log_name() -> &'static str {
    &NAME
}
