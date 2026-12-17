const TABLE: &[u8; 16] = b"0123456789abcdef";

#[inline(always)]
fn scalar(src: &[u8], dst: &mut [u8]) {
    for (&x, pair) in src.iter().zip(dst.chunks_exact_mut(2)) {
        pair[0] = TABLE[(x >> 4) as usize];
        pair[1] = TABLE[(x & 15) as usize];
    }
}

#[target_feature(enable = "ssse3")]
#[unsafe(no_mangle)]
#[inline(never)]
unsafe fn accelerated(src: &[u8], dst: *mut u8) {
    scalar(src, unsafe {
        std::slice::from_raw_parts_mut(dst, src.len() * 2)
    });
}

#[unsafe(no_mangle)]
#[inline(never)]
fn binary(s: &mut Serializer, id: &[u8]) -> (u64, u64) {
    if s.out.len() == s.fail {
        return (s.kind, 0xbad11);
    }
    assert_eq!(id.len(), 32);
    s.out.extend([0xc4, 32]);
    s.out.extend(id);
    (2, 0)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn evm(id: &[u8; 32], s: &mut Serializer) -> Status {
    let (k, e) = if s.human {
        let mut dst = [0u8; 66];
        dst[..2].copy_from_slice(b"0x");
        if std::is_x86_feature_detected!("ssse3") {
            unsafe { accelerated(id, dst[2..].as_mut_ptr()) };
        } else {
            scalar(id, &mut dst[2..]);
        }
        key(s, unsafe { std::str::from_utf8_unchecked(&dst) })
    } else {
        binary(s, id)
    };
    status([k, e])
}
