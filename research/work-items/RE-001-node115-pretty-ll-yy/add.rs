/// Fixed external tag for a layout probe.
pub trait Tagged: Serialize {
    /// Wire variant name.
    const TAG: &'static str;
}
#[inline(never)]
/// Serialize a tagged fixture with pretty indentation.
pub fn emit_tag<T: Tagged>(
    s: &mut Serializer<&mut Vec<u8>, PrettyFormatter>,
    val: &T,
) -> Result<()> {
    ser::Serializer::serialize_newtype_variant(s, "Event", 0, T::TAG, val)
}
#[inline(never)]
/// Serialize a tagged fixture with pretty indentation.
pub fn emit_dynamic<T: Tagged>(
    s: &mut Serializer<&mut Vec<u8>, PrettyFormatter>,
    tag: &'static str,
    val: &T,
) -> Result<()> {
    ser::Serializer::serialize_newtype_variant(s, "Event", 0, tag, val)
}
