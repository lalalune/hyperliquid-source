mod posix_recurrence;
mod tz_info;
enum MappedLocalTime<T> {
    None,
    Single(T),
    Ambiguous(T, T),
}
fn main() {
    let mut counts = [0; 2];
    let mut verify = |text: &[u8]| {
        for ext in [false, true] {
            let expected = tz_info::expected(text, ext);
            assert_eq!(
                posix_recurrence::Transition::parse(text, ext),
                expected,
                "{text:?} ext={ext}"
            );
            counts[expected.is_some() as usize] += 1;
        }
    };
    for n in 0..=370 {
        for prefix in ["", "J"] {
            verify(format!("{prefix}{n}").as_bytes());
        }
    }
    for m in 0..=13 {
        for w in 0..=6 {
            for d in 0..=7 {
                verify(format!("M{m}.{w}.{d}").as_bytes());
            }
        }
    }
    for sign in ["", "+", "-"] {
        for h in 0..=169 {
            for tail in ["", ":", ":0", ":59:59", ":60", ":1:60", ":0:0:0"] {
                verify(format!("M2.5.0/{sign}{h}{tail}").as_bytes());
            }
        }
    }
    for s in [
        "",
        "J",
        "M",
        "1/",
        "1/--1",
        "0/00000000000000000000000000001",
        "J65537",
        "M257.1.0",
        "1/4294967296",
        "1,2",
        " 1",
        "1\0",
    ] {
        verify(s.as_bytes());
    }
    verify(b"J1/\xff");
    println!("rejected={} accepted={} mismatches=0", counts[0], counts[1]);
}
