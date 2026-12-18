static BUILTIN_MARGIN_TABLES: LazyLock<[Map<u64, MarginTier>; 256]> = LazyLock::new(|| {
    std::array::from_fn(|i| {
        let mut rows = VecDeque::new();
        if let Some(max_leverage) = std::num::NonZeroU8::new(i as u8) {
            rows.push_back((
                0,
                MarginTier {
                    pad00: [0; 24],
                    max_leverage,
                    pad19: [0; 3],
                    pad1c: 0,
                },
            ));
        }
        Map::Small(rows)
    })
});
