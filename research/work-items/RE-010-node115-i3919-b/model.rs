// MIT. Inputs are local to the two cancellation blocks.
use std::io::{self, BufRead};
fn route(v: &[u64]) -> String {
    let [looping, base, index, tag, tail, dex_count, book_count, len] = *v else {unreachable!()};
    let id = if looping == 0 {base} else {
        let Some(start) = base.checked_mul(10000) else {return "mul".into()};
        let Some(id) = start.checked_add(index) else {return "add".into()};
        if tag as u32 != 0 && tail != 0 {return "skip".into()}
        id
    };
    let (dex, book) = (id / 10000, id % 10000);
    if dex >= dex_count {return "dex".into()}
    if book >= book_count {return "book".into()}
    let key = if looping == 0 {"borrow"} else {"copy"};
    format!("{} {} {} 1 13 {} {} {}", dex*512, book*288, key, dex, len*696, u8::from(len==0))
}
fn main() {
    for line in io::stdin().lock().lines() {
        let row:Vec<u64> = line.unwrap().split_whitespace().map(|x|x.parse().unwrap()).collect();
        println!("{}",route(&row));
    }
}
