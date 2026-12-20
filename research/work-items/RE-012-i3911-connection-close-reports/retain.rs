// Preserve the common IPv4 and octet functions and a separate user of
// string escaping in the same compilation unit as the line writer.
#[inline(never)]
pub fn retain_type<T: serde::Serialize>() {
    std::hint::black_box(T::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const ());
    std::hint::black_box(serde::ser::format_u8 as *const ());
    std::hint::black_box(escape::<String> as *const ());
}

#[inline(never)]
pub fn escape<T: AsRef<str>>(mut output: &mut Vec<u8>, text: &T) -> std::io::Result<()> {
    serde_json::ser::format_escaped_str_contents(
        &mut output,
        &mut serde_json::ser::CompactFormatter,
        text.as_ref(),
    )
}
