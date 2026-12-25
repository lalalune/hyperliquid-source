// Offline differential probe for std::io::Write. Only synthetic input.
use std::io::Write;

fn main() {
    for cap in [0, 1, 7, 8, 9, 255, 512] {
        for used in [0, cap / 2, cap] {
            let spare = cap - used;
            for n in [0, 1, spare, spare + 1, 503, 504, 1025] {
                let payload = "x".repeat(n);
                for retry in [false, true] {
                    let mut v = Vec::with_capacity(cap);
                    v.resize(used, b'_');
                    assert_eq!(v.capacity(), cap);
                    let writer: &mut dyn Write = &mut v;
                    if retry {
                        writer
                            .write_fmt(format_args!("{}", std::hint::black_box(&payload)))
                            .unwrap();
                    } else {
                        writer.write_all(payload.as_bytes()).unwrap();
                    }
                    assert_eq!(&v[..used], vec![b'_'; used]);
                    assert_eq!(&v[used..], payload.as_bytes());
                    println!(
                        "{cap} {used} {n} {} {} {}",
                        retry as u8,
                        v.len(),
                        v.capacity()
                    );
                }
            }
        }
    }
}
