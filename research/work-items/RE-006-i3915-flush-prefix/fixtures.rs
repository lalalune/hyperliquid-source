fn participant(id: u8) -> Side {
    let tag = (id % 2 != 0).then(|| Slot(Kind::B, [0; 32], Some(vec![[0; 4]; 2])));
    Side {
        first: Flag::A,
        prefix: [0; 6 - DELTA / 8],
        tag: ManuallyDrop::new(tag),
        rest: [0; 72],
        outer: ManuallyDrop::new(Some(vec![[0; 4]; 2])),
        body: [0; 40],
        user: [id; 20],
        tail: [0; 20],
    }
}
#[test]
fn prefix_edges() {
    for count in 0..=2 {
        for state in 0..=2 {
            let mut a = [const { MaybeUninit::<Side>::uninit() }; 2];
            for (i, slot) in a.iter_mut().take(count).enumerate() {
                let mut item = participant((i + 1) as u8);
                *item.outer = match state {
                    0 => None,
                    1 => Some(Vec::new()),
                    _ => Some(vec![[0; 4]; 3]),
                };
                slot.write(item);
            }
            drop(Built(&mut a, count));
            assert_eq!(
                DROPS.with_borrow_mut(std::mem::take),
                (1..=count as u8).collect::<Vec<_>>()
            );
        }
    }
}
