use node115_field1_5_varint_reader::{ReadOutcome, read_slow};
use std::io::{self, Write};

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for selector in [0, 1, 2, 128, 255] {
        for marker in 0..=255 {
            let input = [marker, 128, 1, 2, 3, 4, 5, 6, 7, 99];
            for end in 0..=input.len() {
                let mut cursor = &input[..end];
                let result = read_slow(&mut cursor, selector);
                let value = match result {
                    ReadOutcome::Value(v) => v,
                    ReadOutcome::NeedMore { additional } => additional,
                    ReadOutcome::Invalid { field1, field2 } => {
                        u64::from(field1) * 256 + u64::from(field2)
                    }
                    ReadOutcome::ChargeRejected => panic!("unexpected charge"),
                };
                let used = end - cursor.len();
                assert_eq!(cursor.as_ptr(), input[used..].as_ptr());
                writeln!(out, "{} {value} {used}", result.raw_tag())?;
            }
        }
    }
    out.flush()
}
