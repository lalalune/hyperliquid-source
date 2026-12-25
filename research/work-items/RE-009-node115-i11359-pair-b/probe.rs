// Independent projection of five #115 Exchange map fields. Other fields and
// enclosing validation are assumed successful. Only the fixture encodings.
use std::io::{self, BufRead};

fn project(input: &mut &[u8]) -> Result<[u8; 12], String> {
    let mut fields = [None; 5];
    let count = *input.split_off_first().ok_or("unsupported")?;
    if !(0x81..=0x8f).contains(&count) {
        return Err("unsupported".into());
    }
    for _ in 0..count - 0x80 {
        let key = *input.split_off_first().ok_or("unsupported")?;
        let i = [23, 38, 46, 50, 55]
            .iter()
            .position(|x| *x == key)
            .ok_or("unsupported")?;
        if fields[i].is_some() {
            return Err(format!("duplicate-{key}"));
        }
        let marker = *input.split_off_first().ok_or("tag0")?;
        fields[i] = Some(match (key, marker) {
            (_, 0xc1) => return Err("tag2".into()),
            (55, 0xcf) => {
                if input.len() < 8 {
                    *input = &[];
                    return Err("tag1".into());
                }
                let (word, rest) = input.split_first_chunk().unwrap();
                *input = rest;
                u64::from_be_bytes(*word)
            }
            (55, _) => return Err("unsupported".into()),
            (_, 0xc2) => 0,
            (_, 0xc3) => 1,
            _ => return Err("unsupported".into()),
        });
    }
    let mut out = [0; 12];
    out[0] = fields[0].ok_or("missing-23")? as u8;
    out[1] = fields[1].ok_or("missing-38")? as u8;
    out[2] = fields[2].unwrap_or(1) as u8;
    out[3] = fields[3].unwrap_or(1) as u8;
    out[4..].copy_from_slice(&fields[4].unwrap_or(0).to_le_bytes());
    Ok(out)
}

fn main() {
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let data = line
            .as_bytes()
            .chunks_exact(2)
            .map(|s| u8::from_str_radix(std::str::from_utf8(s).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        let mut cursor = &data[..];
        let outcome = match project(&mut cursor) {
            Ok(bytes) => bytes.iter().map(|x| format!("{x:02x}")).collect(),
            Err(err) => err,
        };
        println!("{} {outcome}", data.len() - cursor.len());
    }
}
