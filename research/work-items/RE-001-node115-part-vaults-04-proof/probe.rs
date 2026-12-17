use vault_flat::flat_writebacks;
use std::io::{self, Read, Write};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut data = data.as_slice();
    let mut out = io::BufWriter::new(io::stdout().lock());
    while !data.is_empty() {
        let (header, rest) = data.split_at(19);
        let [cap, head, count] = [header[0], header[1], header[2]];
        let prior = i64::from_le_bytes(header[3..11].try_into().unwrap());
        let delta = i64::from_le_bytes(header[11..19].try_into().unwrap());
        let (rows, tail) = rest.split_at(cap as usize * 32);
        let (slots, _) = rows.as_chunks::<32>();
        let writes = flat_writebacks(slots, head.into(), count.into(), prior, delta).unwrap();
        let mut emitted = 0;
        for (key, value) in writes {
            emitted += 1;
            out.write_all(&key).unwrap();
            out.write_all(&value.to_le_bytes()).unwrap();
        }
        assert_eq!(emitted, count);
        data = tail;
    }
}
