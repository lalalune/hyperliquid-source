include!("oracle.rs");
fn main() {
    use node115_abci::blake3::compute_vote_digest;
    let mut rows = 0;
    for height in [
        0,
        1,
        126,
        127,
        128,
        129,
        254,
        255,
        256,
        257,
        65534,
        65535,
        65536,
        65537,
        0xffff_fffe,
        0xffff_ffff,
        0x1_0000_0000,
        0x1_0000_0001,
        u64::MAX - 1,
        u64::MAX,
    ] {
        for i in 0..=256 {
            let mut digest = [0; 32];
            if i < 256 {
                digest[i / 8] ^= 1 << (i % 8);
            }
            let expected = vote_oracle(height, digest);
            let actual = compute_vote_digest(height, &digest);
            assert_eq!(actual, expected);
            assert_ne!(actual, compute_vote_digest(height ^ 1, &digest));
            assert_ne!(actual, node115_abci::blake3::compute_leaf_root(&digest));
            rows += 1;
        }
    }
    println!("{rows} vote tuples, {rows} changed heights, {rows} omitted heights");
}
