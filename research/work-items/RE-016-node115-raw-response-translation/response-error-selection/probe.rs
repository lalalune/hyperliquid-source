use node115_raw_response_translation::{
    Finished, Response,
    select::{SelectionError, forwarded},
};
use std::io::{self, BufRead};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let input = line.unwrap();
        match forwarded(input.as_bytes()) {
            Finished::Response(Response::Error {
                tag,
                category,
                code,
                message,
                data,
            }) => println!(
                "{tag}/{category}/{code}/{}/{}",
                hex(&message),
                data.as_deref().map(hex).unwrap_or_default()
            ),
            Finished::Response(Response::Success { tag: 3, hash }) => println!("ok/{}", hex(&hash)),
            Finished::TrailingError22 { cursor, .. } => println!("tail/{cursor}"),
            Finished::DecodeError(SelectionError::Collect(_)) => println!("syntax"),
            Finished::DecodeError(SelectionError::NoVariant) => println!("mismatch"),
            Finished::DecodeError(SelectionError::BeforeDataObject) => println!("object"),
            other => panic!("{other:?}"),
        }
    }
}
