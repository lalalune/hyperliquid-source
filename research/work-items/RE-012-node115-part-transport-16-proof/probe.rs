use node115_tcp_bincode_error::{convert, Boundary};

fn main() {
    for line in std::io::stdin().lines() {
        let mut raw = [0; 24];
        let line = line.unwrap();
        assert_eq!(line.len(), 48);
        for (i, byte) in raw.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&line[2 * i..2 * i + 2], 16).unwrap();
        }
        let frame = vec![0xde, raw[0], raw[1], 0xad];
        let ptr = frame.as_ptr();
        match convert(&raw, frame) {
            Ok(out) => {
                assert_eq!(out.tag, 1);
                let message = out.error.message().to_owned();
                let released = out.error.release();
                assert_eq!(
                    (released.string_len, released.owner_bytes),
                    (message.len(), 80)
                );
                println!("{message}");
            }
            Err(e) => {
                assert_eq!(e.frame.as_ptr(), ptr);
                assert_eq!(e.frame, [0xde, raw[0], raw[1], 0xad]);
                match e.boundary {
                    Boundary::UnsupportedIntegerType(n) => println!("unsupported integer {n}"),
                    Boundary::UnsupportedTag(n) => println!("unsupported tag {n}"),
                }
            }
        }
    }
}
