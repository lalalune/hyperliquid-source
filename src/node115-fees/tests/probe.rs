use node115_fees::vlm::VolumeIndex;

fn cases<const N: usize>() {
    let mut rows = [[0u8; N]; 2];
    let key = [0x42; 20];
    rows[1][N - 24..N - 4].copy_from_slice(&key);
    for i in 0..20 {
        rows[0] = rows[1];
        rows[0][N - 24 + i] ^= 1;
        for distance in [0usize, 1, 15, 16, 35, 48, 63, 64] {
            let start = (i * 13 + 63) % 64;
            let tag = (i * 127 / 19) as u8;
            let mut controls = [0x80; 80];
            let mut buckets = [0; 64];
            controls[start] = tag;
            if distance < 64 {
                let slot = (start + distance) % 64;
                controls[slot] = tag;
                buckets[slot] = 1;
            }
            // Final group starts at +32. Even a later candidate in
            // that group is examined before the empty marker wins.
            controls[(start + 32) % 64] = 0xff;
            controls.copy_within(0..16, 64);
            let index = VolumeIndex {
                controls: &controls,
                buckets: &buckets,
            };
            let result = index.probe(((tag as u64) << 57) | start as u64, &key, &rows);
            assert_eq!(result, (distance < 64).then_some(1));
            println!("probe {N} {i} {distance} {}", result.unwrap_or(99));
        }
    }
}

#[test]
fn probe_layouts() {
    cases::<152>();
    cases::<112>();
    cases::<56>();
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn corrupt_candidate() {
    VolumeIndex {
        controls: &[0; 32],
        buckets: &[2; 16],
    }
    .probe(0, &[0; 20], &[[0; 56]; 2]);
}

#[test]
#[should_panic(expected = "exhausted")]
fn no_empty_control() {
    VolumeIndex {
        controls: &[0x80; 32],
        buckets: &[0; 16],
    }
    .probe(0, &[0; 20], &[[0; 56]; 2]);
}
