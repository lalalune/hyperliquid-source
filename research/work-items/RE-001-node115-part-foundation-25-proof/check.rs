use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut count = [0];
    while input.read(&mut count)? != 0 {
        let mut rows = vec![[0u8; 40]; count[0] as usize];
        input.read_exact(rows.as_flattened_mut())?;
        let result = insertion::pack_small(&mut rows);
        output.write_all(&[result.map_or(255, |packed| packed.len() as u8)])?;
        output.write_all(rows.as_flattened())?;
    }
    Ok(())
}
