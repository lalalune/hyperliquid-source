use ring::cache::{Release, advance};
use ring::consume::Threshold;
use std::io::{self, Read, Write};

fn main() {
    let mut input = io::stdin().lock();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut level = [0; 0x70];
    while input.read_exact(&mut level).is_ok() {
        let mut slab = [[0; 0x110]; 4];
        for slot in &mut slab {
            input.read_exact(slot).unwrap();
        }
        let mut args = [0; 20];
        input.read_exact(&mut args).unwrap();
        let threshold = Threshold::from_context(
            args[..12].try_into().unwrap(),
            f64::from_le_bytes(args[12..].try_into().unwrap()),
        );
        let mut event = [0u64; 4];
        let pending = advance(&mut level, &slab, threshold, |action| {
            event = match action {
                Release::Empty => [1, 0, 0, 0],
                Release::Flat { address, bytes } => [2, address, bytes, 0],
                Release::Tree {
                    root,
                    height,
                    count,
                } => [3, root, height, count],
            };
        })
        .unwrap();
        out.write_all(&level).unwrap();
        out.write_all(&[pending as u8]).unwrap();
        for x in event {
            out.write_all(&x.to_le_bytes()).unwrap();
        }
    }
}
