use std::collections::VecDeque;
use std::io::{self, BufRead};
use weights::amount::AmountStore;

fn store<const N: usize>(shape: &str, value: u64) -> AmountStore<N> {
    let mut fields = shape.split(',').map(|x| x.parse::<usize>().unwrap());
    let (kind, count, head, hit) = (
        fields.next().unwrap(),
        fields.next().unwrap(),
        fields.next().unwrap(),
        fields.next().unwrap(),
    );
    let entries = (0..count).map(|i| {
        let mut payload = [77; N];
        payload[0] = if i == 0 { value } else { 999 };
        ((i + 1 - hit) as u64, payload)
    });
    if kind == 0 {
        AmountStore::Tree(entries.collect())
    } else {
        let mut ring = VecDeque::with_capacity(kind);
        ring.resize(head, (999, [77; N]));
        for _ in 0..head {
            ring.pop_front();
        }
        ring.extend(entries);
        assert_eq!(
            ring.as_slices().1.len(),
            (head + count).saturating_sub(kind)
        );
        AmountStore::Ring(ring)
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace();
        let held = store::<3>(f.next().unwrap(), f.next().unwrap().parse().unwrap());
        let third = store::<4>(f.next().unwrap(), 0);
        let mut called = false;
        let extra = third.extra(|s| {
            assert!(std::ptr::eq(s, &third));
            called = true;
            (
                f.next().unwrap().parse().unwrap(),
                f.next().unwrap().parse().unwrap(),
            )
        });
        println!("{} {} {}", held.held(), called as u8, extra);
    }
}
