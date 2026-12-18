use rustc_hex::{FromHexError, FromHexIter};
#[unsafe(no_mangle)]
pub fn parser(text: &str) -> anyhow::Result<[u8; 20]> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    if text.len() < 40 {
        anyhow::bail!("{}", &"string too short to be Address");
    }
    let n = text.len() - 40;
    let Some(padding) = text.get(..n) else {
        return Err(anyhow::Error::msg("invalid Address"));
    };
    if !padding.chars().all(|c| c == '0') {
        return Err(anyhow::anyhow!(
            "{}",
            &"leading characters of Address string must be '0'"
        ));
    }
    let Some(suffix) = text.get(n..) else {
        return Err(anyhow::Error::msg("invalid Address"));
    };
    let mut it = FromHexIter::new(suffix.strip_prefix("0x").unwrap_or(suffix));
    let mut out = [0; 20];
    for b in &mut out {
        *b = it.next().ok_or(FromHexError::InvalidHexLength)??;
    }
    if it.next().is_some() {
        return Err(FromHexError::InvalidHexLength.into());
    }
    Ok(out)
}
