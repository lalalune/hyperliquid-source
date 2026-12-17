//! RE-001 #3906. See RE-001-node115-part-foundation-31-proof for the
//! node #115 operand derivation and the sparse first-stripe invariant.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use node115_buffer_hash32::node115_buffer_hash32;

fn checksum(bytes: &[u8]) -> u32 {
    // SAFETY: the slice supplies initialized storage throughout the call.
    unsafe { node115_buffer_hash32(bytes.as_ptr(), bytes.len(), 0) }
}

#[test]
#[ignore = "requires a 4 GiB virtual allocation and eight full scans, run in release mode"]
fn nonnull_length_rollover() {
    const N: usize = 1 << 32;
    let mut bytes = vec![0u8; N + 17];
    bytes[..16].copy_from_slice(&[
        0xe8, 0xc0, 0x4c, 0x8d, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0x17, 0x3f, 0xb3, 0x72,
    ]);
    for (i, byte) in bytes[N..].iter_mut().enumerate() {
        *byte = i as u8 + 1;
    }
    for (len, expected) in [
        (N - 1, 0x370d_4d77),
        (N, 0),
        (N + 1, 0xcf65_b03e),
        (N + 4, 0xe39b_c5a3),
        (N + 15, 0xda3d_dae5),
        (N + 16, 0x3c1f_704e),
        (N + 17, 0xbe2e_2f74),
    ] {
        let got = checksum(&bytes[..len]);
        println!("vector {len} {got:08x}");
        assert_eq!(got, expected);
        if len >= N {
            assert_ne!(checksum(&bytes[..len - N]), got, "truncated length {len}");
        }
    }
    bytes[N + 16] ^= 1;
    let changed = checksum(&bytes);
    println!("vector corrupt {changed:08x}");
    assert_eq!(changed, 0x6f1e_aea4);
    assert_ne!(changed, 0xbe2e_2f74);
}
