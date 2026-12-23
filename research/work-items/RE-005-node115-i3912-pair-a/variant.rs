/// Serialize externally tagged string data using the borrow supplied by the caller.
#[inline(never)]
pub fn write_text<W: io::Write, F: Formatter>(
    writer: &mut Serializer<W, F>,
    key: &'static str,
    text: &str,
) -> Result<()> {
    use serde::Serializer as _;
    writer.serialize_newtype_variant("Wire", 1, key, text)
}
