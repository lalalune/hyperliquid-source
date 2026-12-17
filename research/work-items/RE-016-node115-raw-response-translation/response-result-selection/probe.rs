use node115_raw_response_translation::{
    Finished, Response,
    select::{SelectionError, forwarded},
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let input = line.unwrap();
        match forwarded(input.as_bytes()) {
            Finished::Response(Response::Success { tag: 3, hash }) => {
                for b in hash {
                    print!("{b:02x}");
                }
                println!();
            }
            Finished::TrailingError22 { cursor, .. } => println!("tail {cursor}"),
            Finished::DecodeError(SelectionError::Collect(_)) => println!("syntax"),
            Finished::DecodeError(_) => println!("fallback"),
            other => panic!("{other:?}"),
        }
    }
}
