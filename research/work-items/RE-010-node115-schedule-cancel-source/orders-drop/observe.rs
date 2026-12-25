fn main() {
    use inputs::Orders;
    for (indices, first, expected) in [
        (false, 0, vec![16, 64, 224]),
        (false, 5, vec![40, 16, 64, 224]),
        (true, 0, vec![104, 16, 64, 224]),
        (true, 5, vec![104, 40, 16, 64, 224]),
    ] {
        let orders = Orders {
            indices: if indices {
                [3].into()
            } else {
                Default::default()
            },
            first: VecDeque::with_capacity(first),
            additional: Additional::Deque([row(2)].into()),
        };
        COUNT.store(0, SeqCst);
        ACTIVE.store(true, SeqCst);
        drop(orders);
        ACTIVE.store(false, SeqCst);
        let sizes: Vec<_> = SIZES[..COUNT.load(SeqCst)]
            .iter()
            .map(|s| s.load(SeqCst))
            .collect();
        println!("index={indices} first={first} release sizes={sizes:?}");
        assert_eq!(sizes, expected);
    }
}
