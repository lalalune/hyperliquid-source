use evm_rpc::forwarder::{Response, finish_forward_body};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let hex = line.unwrap();
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let body = String::from_utf8(bytes).unwrap();
        match finish_forward_body(&body).unwrap() {
            Response::Success { tag, hash } => {
                print!("{tag}");
                for b in hash {
                    print!("{b:02x}");
                }
                println!();
            }
            Response::Error {
                tag,
                category,
                code,
                message,
                data,
            } => {
                print!("{tag}/{category}/{code}/");
                for b in message {
                    print!("{b:02x}");
                }
                if let Some(value) = data {
                    print!("/");
                    for b in value {
                        print!("{b:02x}");
                    }
                }
                println!();
            }
        }
    }
}
