#[inline(never)]
pub fn flush(out: &mut std::io::BufWriter<std::fs::File>) -> std::io::Result<()> {
    std::io::Write::flush(out)
}
