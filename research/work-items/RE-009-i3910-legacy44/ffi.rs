// Test-only Rust consumer of the pre-existing checkpoint workspace's zstd-sys.
// Offline, synthetic trusted cases. No dependency or production code changes.
use zstd_sys as z;
fn bytes(s: &str) -> Vec<u8> {
    if s == "-" {
        return vec![];
    }
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn main() {
    let mut outcomes = [0; 2];
    // SAFETY: no arguments. Linked to checkpoint zstd-sys.
    assert_eq!(unsafe { z::ZSTD_versionNumber() }, 10600);
    for line in include_str!("cases.txt").lines() {
        let w: Vec<&str> = line.split_ascii_whitespace().collect();
        assert_eq!(w.len(), 12);
        assert_eq!(w[0], "legacy");
        let mut frame = bytes(w[3]);
        let dict = bytes(w[4]);
        let mut cap = 0usize;
        for shift in (0..35).step_by(7) {
            let byte = frame.remove(0);
            cap |= ((byte & 127) as usize) << shift;
            if byte < 128 {
                break;
            }
        }
        assert!(cap <= 8000 && !frame.is_empty());
        assert_eq!(cap, w[5].parse().unwrap());
        let mut dst = [0xacu8; 8032];
        // SAFETY: each context is created, used and freed in this scope.
        // dst is exclusive, allocated for at least cap bytes and disjoint
        // from immutable dictionary/frame slices. No references escape.
        let (k, err) = unsafe {
            let dc = z::ZSTD_createDCtx();
            assert!(!dc.is_null());
            let ptr = if dict.is_empty() {
                std::ptr::null()
            } else {
                dict.as_ptr().cast()
            };
            let k = z::ZSTD_decompress_usingDict(
                dc,
                dst.as_mut_ptr().cast(),
                cap,
                frame.as_ptr().cast(),
                frame.len(),
                ptr,
                dict.len(),
            );
            assert_eq!(z::ZSTD_freeDCtx(dc), 0);
            (k, z::ZSTD_getErrorCode(k) as u32)
        };
        assert_eq!(err, w[7].parse().unwrap(), "{} {}", w[1], w[2]);
        let ok = err == 0;
        assert_eq!(w[6], if ok { "ok" } else { "codec-error" });
        if ok {
            assert!(k <= cap);
            assert_eq!(dst[..k], bytes(w[8]));
        }
        assert!(dst[cap..].iter().all(|&b| b == 0xac));
        outcomes[(!ok) as usize] += 1;
    }
    println!(
        "PASS Rust FFI zstd-sys 10600 accepted={} rejected={}",
        outcomes[0], outcomes[1]
    );
}
