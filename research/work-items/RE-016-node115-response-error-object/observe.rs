use std::io::{self, BufRead};
use node115_raw_response_translation::{Data, Decoded, Finished, Response, finish_decoded};
fn main() {
    for line in io::stdin().lock().lines() {
        let text: String = line.unwrap().split_whitespace()
            .map(|w| char::from_u32(u32::from_str_radix(w,16).unwrap()).unwrap()).collect();
        let data = Data::ObjectEntries(vec![
            (format!("z{text}"), Data::String(text.clone())),
            ("a".into(), Data::Array(vec![Data::ObjectEntries(vec![("k".into(), Data::String(text))]), Data::Null])),
        ]);
        let error = Decoded::Error { code: -32603, message: b"server".to_vec(), data: Some(data) };
        let Finished::Response(Response::Error { tag: 1, category: 6, code: -32603, message, data: Some(wire) }) =
            finish_decoded(b" ",0,Ok::<_, ()>(error)) else { panic!("missing error data") };
        assert_eq!(message, b"server");
        for b in wire { print!("{b:02x}"); }
        println!();
    }
}
