use node115_raw_response_translation::{encode_selected, Data};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let x = line.unwrap().parse::<f64>().unwrap();
        let value = Data::ObjectEntries(vec![(
            "fee".into(),
            Data::Array(vec![Data::Float(x), Data::Bool(false)]),
        )]);
        match encode_selected(&value) {
            Ok(bytes) => println!("{}", String::from_utf8(bytes).unwrap()),
            Err(stop) => println!("{:?}", stop.boundary),
        }
    }
}
