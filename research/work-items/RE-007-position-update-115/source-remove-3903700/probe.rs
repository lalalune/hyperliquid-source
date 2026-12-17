use node115_position_transition::{
    merge::Position,
    physical::{MergeSource, Storage},
};
use std::io::{self, Read, Write};
fn put(out: &mut impl Write, p: &Position) {
    out.write_all(&p.header).unwrap();
    for x in [
        p.size,
        p.adjustments[0],
        p.adjustments[1],
        p.adjustments[2],
        p.value as i64,
    ] {
        out.write_all(&x.to_le_bytes()).unwrap();
    }
    out.write_all(&p.tail).unwrap();
}
fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut buf = data.as_slice();
    let mut out = io::stdout().lock();
    fn word(b: &mut &[u8]) -> usize {
        let n = u64::from_le_bytes(*b.first_chunk().unwrap());
        *b = &b[8..];
        n as usize
    }
    while !buf.is_empty() {
        let n = word(&mut buf);
        let mut src = MergeSource::try_from(Storage::Tree(buf[..n].to_vec())).unwrap();
        buf = &buf[n..];
        for _ in 0..word(&mut buf) {
            let row = src.remove(word(&mut buf) as u64);
            out.write_all(&[row.is_some() as u8]).unwrap();
            if let Some(r) = row {
                put(&mut out, &r);
            }
            let (c, h, n) = match &src {
                MergeSource::Tree(t) => (1usize << 63, 0, t.len()),
                MergeSource::Ring(r) => r.shape(),
            };
            for x in [c, h, n] {
                out.write_all(&x.to_le_bytes()).unwrap();
            }
        }
        match src {
            MergeSource::Tree(t) => {
                for (k, v) in t {
                    out.write_all(&k.to_le_bytes()).unwrap();
                    put(&mut out, &v);
                }
            }
            MergeSource::Ring(r) => {
                for e in r.visits() {
                    out.write_all(&e.key.to_le_bytes()).unwrap();
                    put(&mut out, &e.row);
                }
            }
        }
    }
}
