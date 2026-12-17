use node115_slice20_equal::{
    tag95_native::Items,
    tag95_order::Ordered,
    tag95_payload::Payload,
    tracker::{Search, SearchError, search_retained},
};
use std::collections::BTreeMap;
use std::io::{self, Read};

fn payload(kind: u8, v: u8, tree: bool) -> Payload {
    match kind {
        0 => Payload::Key([v; 20]),
        1 => Payload::Byte1(v),
        2 if tree => Payload::Collection(Items::Tree(Default::default())),
        2 => Payload::Collection(Items::Queue(Default::default())),
        3 => Payload::Slot3,
        4 => Payload::Slot4,
        5 => Payload::Byte5(v),
        _ => panic!(),
    }
}

fn main() {
    let mut input = io::stdin().lock();
    let mut header = [0; 4];
    while input.read_exact(&mut header).is_ok() {
        let [kind, v, n, scenario] = header;
        let mut image = vec![0; 16384];
        input.read_exact(&mut image).unwrap();
        let mut keys = BTreeMap::new();
        for _ in 0..n {
            let mut row = [0; 4];
            input.read_exact(&mut row).unwrap();
            let [lo, hi, k, value] = row;
            let key = usize::from(u16::from_le_bytes([lo, hi]));
            keys.insert(
                key,
                Ordered::try_from(payload(k, value, true)).ok().unwrap(),
            );
        }
        let left = payload(kind, v, true);
        let right = payload(kind, v, false);
        let kept = left.retain_match(right).unwrap();
        let query = Ordered::try_from(kept).ok().unwrap();
        if kind == 2 {
            assert!(matches!(query, Ordered::Collection(ref c) if matches!(c.0, Items::Queue(_))));
        }
        let mut calls = vec![];
        let result = search_retained(&image, &query, |key| {
            calls.push(key);
            keys.get(&key)
        });
        let exit = match result {
            Ok(Search::Found(k)) => k as i32,
            Ok(Search::Miss) => -1,
            Ok(Search::Alternate(h)) => -(h as i32),
            Err(SearchError::Image) => -2,
            Err(SearchError::MissingPayload(k)) => -(k as i32),
        };
        println!("{scenario} {exit} {calls:?}");
    }
}
