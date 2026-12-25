// MIT. Opaque bytes represent storage, never dereferenced as pointers.
use std::io::{self, BufRead};

enum Next {
    Diagnostic { payload: [u8; 56], zero_exit: bool },
    MissingCommand,
    Install([u8; 120]),
}

fn head(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}

fn handoff(parsed: &[u8; 80], select: impl FnOnce([u8; 80]) -> [u8; 120]) -> Next {
    if head(parsed) == (1 << 63) + 1 {
        let payload: [u8; 56] = parsed[8..64].try_into().unwrap();
        return Next::Diagnostic {
            zero_exit: matches!(payload[48], 15 | 16),
            payload,
        };
    }
    let command = select(*parsed);
    if head(&command) as u32 == 16 {
        Next::MissingCommand
    } else {
        Next::Install(command)
    }
}

fn emit(label: &str, data: &[u8]) {
    print!("{label}");
    for byte in data {
        print!("{byte:02x}");
    }
    println!();
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let bytes: Vec<_> = line
            .as_bytes()
            .chunks_exact(2)
            .map(|x| u8::from_str_radix(std::str::from_utf8(x).unwrap(), 16).unwrap())
            .collect();
        let next = handoff(bytes[..80].try_into().unwrap(), |snapshot| {
            emit("config ", &snapshot);
            bytes[80..].try_into().unwrap()
        });
        match next {
            Next::Diagnostic { payload, zero_exit } => {
                emit(if zero_exit { "zero " } else { "report " }, &payload);
            }
            Next::MissingCommand => println!("missing"),
            Next::Install(command) => emit("install ", &command),
        }
    }
}
