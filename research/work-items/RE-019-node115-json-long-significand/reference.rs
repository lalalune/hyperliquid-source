use std::io::{self, BufRead};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for line in io::stdin().lock().lines() {
        let line = line?;
        let mut stream = serde_json::Deserializer::from_str(&line).into_iter::<f64>();
        let value = stream.next().ok_or("missing JSON number")??;
        println!("{:016x}\t{}", value.to_bits(), stream.byte_offset());
    }
    Ok(())
}
