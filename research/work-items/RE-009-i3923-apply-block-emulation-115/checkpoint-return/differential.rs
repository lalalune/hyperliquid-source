use node115_abci::apply_block_115::PostApplyCheckpoint115 as Checkpoint;

fn main() {
    let mut count = 0;
    for line in include_str!("target.log").lines() {
        let Some(hex) = line.strip_prefix("mapping ") else {
            continue;
        };
        let map: [usize; 128] =
            std::array::from_fn(|i| usize::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
        for seed in 0..=255u8 {
            for height in [0, 1, 9999, 10000, 1 << 63, u64::MAX, 0x123456789abcdef0] {
                let mut input: [u8; 128] = std::array::from_fn(|i| (i as u8).wrapping_add(seed));
                let row = Checkpoint {
                    descriptors: input[..56].try_into().unwrap(),
                    height,
                    linked_digest: input[64..96].try_into().unwrap(),
                    state_digest: input[96..].try_into().unwrap(),
                };
                input[56..64].copy_from_slice(&height.to_le_bytes());
                let expected = map.map(|i| input[i]);
                let mut out = [seed; 128];
                Checkpoint::write(Some(&row), &mut out).unwrap();
                assert_eq!(out, expected);
                assert_eq!(Checkpoint::decode(&expected).as_ref(), Some(&row));
                out.swap(64, 96);
                assert_ne!(Checkpoint::decode(&out).as_ref(), Some(&row));
                count += 1;
            }
        }
    }
    assert_eq!(count, 7168);
    for seed in 0..=255 {
        let mut out = [seed; 128];
        Checkpoint::write(None, &mut out).unwrap();
        assert_eq!(out[..8], (1u64 << 63).to_le_bytes());
        assert_eq!(out[8..], [seed; 120]);
        assert_eq!(Checkpoint::decode(&out), None);
        out[0] = 1;
        let mut invalid = Checkpoint::decode(&out).unwrap();
        invalid.descriptors[0] = 0;
        let before = out;
        assert_eq!(Checkpoint::write(Some(&invalid), &mut out), None);
        assert_eq!(out, before);
    }
    println!("mappings=4 present={count} swapped_rejected={count} absent=256 collisions=256");
}
