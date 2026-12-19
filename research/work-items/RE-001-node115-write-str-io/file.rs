use std::io::{self, Write};
pub fn file(sink:&mut std::fs::File, args: std::fmt::Arguments<'_>) -> io::Result<()> {
    sink.write_fmt(args)
}
