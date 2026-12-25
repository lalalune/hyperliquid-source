// MIT. Appended only to a private staging copy of sequences.rs for testing.
// Enumerate the generated rows without consulting the ELF.
#[test]
fn write_generated_rows() {
    use std::io::Write;
    let mut file = std::fs::File::create(std::env::var("ROWS").unwrap()).unwrap();
    writeln!(file, "kind\tstate\tsymbol\tbase\textra\tbits\tbegin\tend").unwrap();
    for (kind, name) in [
        (Alphabet::Literal, "LL"),
        (Alphabet::Offset, "OF"),
        (Alphabet::Match, "ML"),
    ] {
        let table = kind.predefined().unwrap();
        let mut size = Reverse {
            data: &[0, 0],
            left: 16,
        };
        assert_eq!(table.start(&mut size).unwrap(), 0);
        let states = 1usize << (16 - size.left);
        for state in 0..states {
            let row = table.entry(state);
            let code = usize::from(row.symbol);
            let (base, extra) = match kind {
                Alphabet::Literal => LL[code],
                Alphabet::Match => ML[code],
                Alphabet::Offset => (
                    match code {
                        0 => 0,
                        1 => 1,
                        n => (1 << n) - 3,
                    },
                    code as u8,
                ),
            };
            let mut low = Reverse {
                data: &[0, 0],
                left: usize::from(row.bits),
            };
            let mut high = Reverse {
                data: &[255, 255],
                left: usize::from(row.bits),
            };
            let begin = row.next(&mut low).unwrap();
            let end = row.next(&mut high).unwrap();
            assert!(begin <= end && end < states);
            writeln!(
                file,
                "{name}\t{state}\t{code}\t{base}\t{extra}\t{}\t{begin}\t{end}",
                row.bits
            )
            .unwrap();
        }
    }
}
