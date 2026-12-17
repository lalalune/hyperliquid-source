use node115_reverse_word256::append_from_cursor;
use std::io::{self, Write};

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let input: [u8; 66] = core::array::from_fn(|i| i as u8);
    for mut count in (0..=1024).chain([1025, 0x8000000000000000, u64::MAX]) {
        let mut slots = [[0xa5; 32]; 1024];
        let mut cursor = &input[1..];
        let start = cursor.as_ptr() as usize;
        let status = append_from_cursor(&mut count, &mut slots, &mut cursor).unwrap();
        let delta = cursor.as_ptr() as usize - start;
        for field in [status, count, delta as u64, cursor.len() as u64] {
            out.write_all(&field.to_le_bytes())?;
        }
        out.write_all(slots.as_flattened())?;
    }
    out.flush()
}
