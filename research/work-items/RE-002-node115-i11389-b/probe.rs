// MIT. Retain both directions of the public IDNA conversion interface.
pub fn roundtrip(domain: &str) -> Result<String, idna::Errors> {
    let ascii = idna::domain_to_ascii(domain)?;
    let (unicode, status) = idna::domain_to_unicode(&ascii);
    status.map(|_| unicode)
}
