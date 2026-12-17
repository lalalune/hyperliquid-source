use position_cursor::{advance, Nodes, State};
use std::io::{self, BufRead};

fn main() {
    let mut nodes = Nodes::new();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace();
        match f.next().unwrap() {
            "clear" => nodes.clear(),
            "node" => {
                let addr = f.next().unwrap().parse().unwrap();
                let data = f.next().unwrap();
                nodes.insert(
                    addr,
                    (0..data.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&data[i..i + 2], 16).unwrap())
                        .collect(),
                );
            }
            "run" => {
                let mut state: State = std::array::from_fn(|_| f.next().unwrap().parse().unwrap());
                loop {
                    let result = advance(&mut state, &nodes);
                    match &result {
                        Ok(Some((k, v))) => {
                            print!("{k}/");
                            for b in v {
                                print!("{b:02x}");
                            }
                        }
                        Ok(None) => print!("end"),
                        Err(e) => print!("{e:?}"),
                    }
                    print!("@{state:?} ");
                    if !matches!(result, Ok(Some(_))) {
                        break;
                    }
                }
                println!();
            }
            _ => panic!(),
        }
    }
}
