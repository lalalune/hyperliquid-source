include!("../../../../src/dex-registry/tests/registration_pair.rs");

fn main() {
    use std::io::{BufWriter, Write};
    let mut out = BufWriter::new(std::io::stdout().lock());
    for (existing, embedded) in [
        (false, 0),
        (false, 1),
        (false, 2),
        (false, usize::MAX),
        (true, 1),
    ] {
        for tag in 0..=u16::MAX {
            for (first, second) in [(tag, 0x1a2), (0x1a2, tag)] {
                let (status, trace, index, count, value, recorded) =
                    run_case(existing, embedded, first, second);
                writeln!(
                    out,
                    "{status} {trace} {index} {count} {value} {}",
                    recorded as u8
                )
                .unwrap();
            }
        }
    }
}
