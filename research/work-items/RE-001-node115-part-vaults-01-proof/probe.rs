use std::io::{self, Read, Write};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(input.len() % 220, 0);
    let mut writer = io::BufWriter::new(io::stdout().lock());
    for record in input.chunks_exact_mut(220) {
        let (ctx, rest) = record.split_at_mut(182);
        let (id, out) = rest.split_at_mut(20);
        let pass = guards::apply_prelude(
            out.try_into().unwrap(),
            (&*ctx).try_into().unwrap(),
            (&*id).try_into().unwrap(),
        );
        writer.write_all(&[pass as u8]).unwrap();
        writer.write_all(out).unwrap();
    }
}
