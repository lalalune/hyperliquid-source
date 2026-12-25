//! Independent uses of the archived dependencies. Compile as a library only.
#![forbid(unsafe_code)]

pub fn blocking() -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_blocking(|| ())
}

pub fn encode(input: &[u8]) -> String {
    base64::encode(input)
}

pub fn release(value: std::sync::OnceLock<Box<usize>>) {
    drop(value)
}

pub fn quote(input: &str) -> Result<std::borrow::Cow<'_, str>, shlex::QuoteError> {
    shlex::try_quote(input)
}

pub fn describe(value: shlex::QuoteError) -> (String, String) {
    (value.to_string(), format!("{value:?}"))
}
