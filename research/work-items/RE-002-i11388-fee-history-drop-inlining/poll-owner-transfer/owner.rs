// MIT. Byte origins for the two ways to enter fee-history's inner initial state.
fn enter(fresh: bool, frame: &mut [u16; 755]) -> Option<[u16; 16]> {
    let saved = if fresh {
        let pair = frame[16..32].try_into().unwrap();
        frame[0x2f1..=0x2f2].fill(0);
        frame.copy_within(56..64, 64);
        frame.copy_within(0..64, 72);
        frame[0x2e8] = 0;
        Some(pair)
    } else {
        None
    };
    frame[0x2e9..0x2ee].fill(0);
    frame[0x2ee] = 1;
    frame.copy_within(112..120, 136);
    frame.copy_within(128..136, 144);
    frame.copy_within(72..112, 152);
    saved
}

fn main() {
    for fresh in [true, false] {
        let mut frame = std::array::from_fn(|i| 256 + i as u16);
        let saved = enter(fresh, &mut frame);
        println!("{frame:?}");
        println!("{:?}", saved.as_slice().as_flattened());
    }
}
