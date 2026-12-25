use node115_modify_window_admission::{
    amount::available,
    spot::{search, Node, Spot},
};
use std::collections::VecDeque;
fn row(k: u64) -> [u64; 4] {
    [k, k.wrapping_mul(137), k.wrapping_add(13), !k]
}
fn emit(map: Spot<'_>, key: u64) {
    let [a, b] = map.pair(key).unwrap_or([0, 0]);
    let amount = available(
        key,
        None,
        None,
        |_| unreachable!(),
        |_, _, _| unreachable!(),
        |t| map.pair(t),
        |_| {},
    )
    .unwrap();
    println!("{a} {b} {amount}");
}
fn main() {
    for n in 0..=16 {
        for head in 0..16 {
            // Rotating a full buffer advances its head. Recreate it to
            // keep the split deterministic across cases.
            let mut d = VecDeque::from((0..16).map(row).collect::<Vec<_>>());
            for _ in 0..head {
                let x = d.pop_front().unwrap();
                d.push_back(x);
            }
            d.truncate(n);
            for (i, r) in d.iter_mut().enumerate() {
                *r = row(i as u64 * 2 + 1);
            }
            assert_eq!(d.as_slices().0.len(), n.min(16 - head));
            for key in (0..=33).chain([u64::MAX]) {
                match search(&d, &key) {
                    Ok(i) => print!("H{i} "),
                    Err(i) => print!("M{i} "),
                }
                emit(Spot::Deque(&d), key);
            }
        }
    }
    let a = [row(1), row(3)];
    let b = [row(9), row(11)];
    let c = [row(1 << 63), row(u64::MAX)];
    let children = [&a, &b, &c].map(|entries| Node {
        entries,
        children: &[],
    });
    let entries = [row(7), row(13)];
    let root = Node {
        entries: &entries,
        children: &children,
    };
    for key in (0..16).chain([(1 << 63) - 1, 1 << 63, (1 << 63) + 1, u64::MAX]) {
        emit(Spot::Tree(Some(&root)), key);
        emit(Spot::Tree(None), key);
    }
}
