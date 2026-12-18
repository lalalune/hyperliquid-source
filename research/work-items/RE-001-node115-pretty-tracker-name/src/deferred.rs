// Appended to the temporary serde_json::ser module in the probe.
#[inline]
fn deferred<W: io::Write + ?Sized, F: Formatter + ?Sized>(
    w: &mut W,
    f: &mut F,
    name: impl FnOnce() -> &'static str,
) -> io::Result<()> {
    f.begin_string(w)?;
    format_escaped_str_contents(w, f, name())?;
    f.end_string(w)
}
