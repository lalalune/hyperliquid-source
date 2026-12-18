// Authored fixture runner; never consumes native pointers. MIT.
mod sizes;
use sizes::Layout as L;
use std::io::{self, BufRead};
fn parse<'a>(it: &mut impl Iterator<Item=&'a str>) -> L {
    let tag: u32 = it.next().unwrap().parse().unwrap();
    let n: u32 = it.next().unwrap().parse().unwrap();
    let ptr = std::ptr::NonNull::<u8>::dangling().as_ptr();
    match tag {
        0 => L::Static(n,ptr), 2 => L::Dynamic(n,ptr),
        1|3|4 => { let v = (0..n).map(|_| parse(it)).collect();
            match tag {1=>L::StaticGroup(v),3=>L::DynamicGroup(v),_=>L::Array(v)} },
        _ => panic!("invalid fixture"),
    }
}
fn main() {
    assert_eq!(std::mem::size_of::<L>(),32);
    assert_eq!(std::mem::align_of::<L>(),8);
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let line=line.unwrap(); let mut it=line.split_whitespace();
        let t=parse(&mut it); assert!(it.next().is_none());
        let h=std::panic::catch_unwind(|| sizes::head(&t)).map(|x|x.to_string()).unwrap_or("overflow".into());
        let b=std::panic::catch_unwind(|| sizes::tail(&t)).map(|x|x.to_string()).unwrap_or("overflow".into());
        println!("{h} {b}");
    }
}
