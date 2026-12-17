mod fixture {
    include!("fixture.rs");
}
use node115_order_group_admission::conversion::priority;
use std::io::{Read, Write};
fn main() {
    let mut data = vec![];
    std::io::stdin().read_to_end(&mut data).unwrap();
    let mut cursor = data.as_slice();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    while !cursor.is_empty() {
        let header: &[u8; 88] = cursor[..88].try_into().unwrap();
        let cfg = cursor[88..152].try_into().unwrap();
        let count = usize::from_le_bytes(header[16..24].try_into().unwrap());
        let rows = cursor[152..152 + 56 * count].as_chunks::<56>().0;
        let bid = if header[80] == 3 {
            u32::from_le_bytes(header[84..].try_into().unwrap())
        } else {
            0
        };
        let mut seed = std::array::from_fn(|j| j as u8);
        let (image, calls) = fixture::run(header, cfg, rows, seed);
        priority::check(&mut seed, cfg, bid, rows);
        out.write_all(&seed).unwrap();
        out.write_all(&image).unwrap();
        out.write_all(&[calls]).unwrap();
        cursor = &cursor[152 + 56 * count..];
    }
}
