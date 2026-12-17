//! MIT. RE-001 #3906. The matcher is opaque. Return the visible AL decision
//! from 0x60bf5f0 for a stable descriptor and valid input slices.
fn accepted<'a>(kind: u32, candidate: &[u8], matcher: impl FnOnce() -> (u8, &'a [u8])) -> bool {
    if !(1..=3).contains(&kind) {
        return false;
    }
    let (status, output) = matcher();
    if status != 0 {
        return false;
    }
    (kind != 1 && candidate == b"nullptr") || candidate == output
}

fn main() {
    let names: &[&[u8]] = &[b"", b"nullptr", b"nullper", b"custom", b"nul\0ptr", b"nullptrx"];
    for kind in [0, 1, 2, 3, 4, u32::MAX] {
        for status in [0, 1, 255] {
            for &candidate in names {
                for &output in names {
                    let mut called = false;
                    let result = accepted(kind, candidate, || {
                        called = true;
                        (status, output)
                    });
                    assert_eq!(called, (1..=3).contains(&kind));
                    print!("{}", u8::from(result));
                }
                println!();
            }
        }
    }
}
