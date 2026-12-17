use node115_four_word_prefix::Error;
use node115_u64_reader_state::Error as Read;
use optional_status::{decode_optional_status, StatusError};
use std::io::{self, BufRead};

fn read_error(e: Read) -> String {
    match e {
        Read::Limit => "limit".into(),
        Read::UnexpectedEnd { additional } => format!("end {additional}"),
        Read::Invalid {
            expected_raw,
            found_raw,
        } => format!("invalid {expected_raw} {found_raw}"),
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let row = line.unwrap();
        let mut cells = row.split(',');
        let hex = cells.next().unwrap();
        let bytes: Vec<_> = hex
            .as_bytes()
            .chunks_exact(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect();
        let limit = match cells.next().unwrap() {
            "-" => None,
            n => Some(n.parse().unwrap()),
        };
        let mut input = bytes.as_slice();
        let mut charge = cells.next().unwrap().parse().unwrap();
        let value = match decode_optional_status(&mut input, limit, &mut charge) {
            Ok(None) => "absent".into(),
            Ok(Some(f)) => {
                let [a, b, c, e] = f.words;
                let tail = f.tail.map_or("-".into(), |n| n.to_string());
                format!("ok {a} {b} {c} {e} {tail}")
            }
            Err(StatusError::MarkerLimit) => "marker limit".into(),
            Err(StatusError::MissingMarker) => "marker end 1".into(),
            Err(StatusError::Presence { found_raw }) => format!("presence {found_raw}"),
            Err(StatusError::Payload(Error::Mode { found_raw })) => format!("mode {found_raw}"),
            Err(StatusError::Payload(Error::Read(e))) => read_error(e),
        };
        println!("{value},{}:{}", bytes.len() - input.len(), charge);
    }
}
