use decimal::{MethodValue::*, method_value};
fn main() {
    let data = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let (table, tags) = data.split_at(256);
    let mut count = 0;
    let mut check = |s: &[u8]| {
        let mut expected = if s.is_empty() || s.iter().any(|&x| table[x as usize] == 0) {
            11
        } else if s.len() >= 15 {
            10
        } else {
            9
        };
        for (i, name) in [
            b"GET".as_slice(),
            b"PUT",
            b"HEAD",
            b"POST",
            b"PATCH",
            b"TRACE",
            b"DELETE",
            b"CONNECT",
            b"OPTIONS",
        ]
        .iter()
        .enumerate()
        {
            if *name == s {
                expected = tags[i];
            }
        }
        let actual = method_value(s);
        assert_eq!(actual.tag(), expected, "{s:?}");
        match actual {
            Inline(x) | Allocated(x) => assert_eq!(x, s),
            Invalid => assert_eq!(expected, 11),
            Standard(_) => assert!(expected < 9),
        }
        count += 1;
    };
    check(b"");
    for mut bytes in (1..=16).chain([64]).map(|n| vec![b'x'; n]).chain(
        [
            b"GET".as_slice(),
            b"PUT",
            b"HEAD",
            b"POST",
            b"PATCH",
            b"TRACE",
            b"DELETE",
            b"CONNECT",
            b"OPTIONS",
        ]
        .map(|x| x.to_vec()),
    ) {
        for i in 0..bytes.len() {
            let save = bytes[i];
            for b in 0..=255 {
                bytes[i] = b;
                check(&bytes);
            }
            bytes[i] = save;
        }
    }
    println!("passed {count} comparisons");
}
