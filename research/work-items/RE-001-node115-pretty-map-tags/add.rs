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
/// # Safety
/// The caller must supply valid UTF-8.
pub unsafe fn emit_fixed<T: Tagged, const N: usize>(
    s: &mut Serializer<&mut Vec<u8>, PrettyFormatter>,
    tag: &'static [u8; N],
    val: &T,
) -> Result<()> {
    ser::Serializer::serialize_newtype_variant(
        s,
        "Event",
        0,
        unsafe { std::str::from_utf8_unchecked(tag) },
        val,
    )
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
