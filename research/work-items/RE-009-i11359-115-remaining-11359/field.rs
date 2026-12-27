// MIT. Selected fresh-marker route only. Input starts after slot 10.
#[derive(Debug)]
enum Stop {
    Truncated,
    TypeMismatch,
    Unsupported,
}

fn read_flag(remaining: &mut u32, input: &mut &[u8]) -> Result<bool, Stop> {
    if *remaining == 0 {
        return Ok(false);
    }
    *remaining -= 1;
    let (marker, rest) = input.split_first().ok_or(Stop::Truncated)?;
    *input = rest;
    match marker {
        0xc2 => Ok(false),
        0xc3 => Ok(true),
        0xc1 => Err(Stop::TypeMismatch),
        _ => Err(Stop::Unsupported),
    }
}

fn main() {
    for (count, bytes) in [
        (11, &[0xc3][..]),
        (12, &[0xc2]),
        (12, &[0xc3]),
        (13, &[0xc3, 0]),
        (12, &[]),
        (12, &[0xc1]),
    ] {
        let mut remaining = count - 11;
        let mut input = bytes;
        let result = read_flag(&mut remaining, &mut input);
        // Project only if later fields and the enclosing visitor succeed.
        let mut context = [0xa5; 128];
        if let Ok(flag) = result {
            context[0x78] = u8::from(flag);
        }
        println!("{count} {bytes:02x?} {result:?} {remaining} {} {:02x}",
                 bytes.len() - input.len(), context[0x78]);
    }
}
