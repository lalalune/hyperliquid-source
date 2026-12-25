// Only the reconstructed crate runs. The trailing x prevents an extra digit
// from accidentally producing a successful parse.
use node115_replica_end_height::{CountError, parse_count_output};

fn main() {
    let mut total = 0;
    for c in char::MIN..=char::MAX {
        let mut input = [b'7', 0, 0, 0, 0, 0];
        let end = 1 + c.encode_utf8(&mut input[1..]).len();
        input[end] = b'x';
        match parse_count_output(0, &input[..=end]) {
            Ok(7) => println!("{:04x}", c as u32),
            Err(CountError::Number(e)) if *e.kind() == std::num::IntErrorKind::InvalidDigit => {}
            other => panic!("{c:?} produced {other:?}"),
        }
        total += 1;
    }
    assert_eq!(total, 0x110000 - 0x800);
}
