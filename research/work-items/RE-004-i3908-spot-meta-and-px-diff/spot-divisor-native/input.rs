// Empty and singleton indexes do not access the control pointer.
pub fn fixture(base: u64, quote: u64, size: u8, wei: u8, mode: u64) -> Meta {
    std::hint::black_box(FIND);
    let mut tokens = vec![[0; 344]; 2];
    tokens[0][72] = size;
    tokens[1][73] = wei;
    let rows = match mode {
        0 => vec![],
        1 => vec![[0, base, 0]],
        2 => vec![[0, !base, 0]],
        _ => unreachable!(),
    };
    Meta {
        pairs: vec![[!0; 4], [base, quote, 0, 0]],
        tokens,
        reserved: [0; 3],
        table: Table {
            rows,
            ctrl: std::ptr::null(),
            mask: 0,
            other: [0; 2],
        },
        seeds: RandomState::new(),
    }
}
