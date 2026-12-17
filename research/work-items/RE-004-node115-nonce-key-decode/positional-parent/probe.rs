use node115_nonce_key_decode::sequence::{read_positional_parent, ArrayError, ParentError::*};
fn main() {
    let mut scratch = Vec::new();
    let mut run = |s: &[u8], m: u8, d: u8| {
        let mut seen = Vec::new();
        let result = read_positional_parent(s, m, d, &mut scratch, |k, x, mode, depth| {
            seen.push((k, mode, depth));
            (x[0] == b'0' + k as u8).then_some(1)
        });
        let tag = match result {
            Ok((v, n)) if v.is_empty() => char::from_digit(n as u32, 16).unwrap(),
            Err(Open(ArrayError::DepthZero)) => 'Z',
            Err(Open(ArrayError::DepthOne)) => 'D',
            Err(Nonce(ArrayError::DepthOne)) => 'N',
            Err(TrailingComma) => 'T',
            Err(ExtraData) => 'X',
            Err(Exhausted) => 'E',
            Err(Missing(k)) => {
                if k == 0 {
                    'M'
                } else {
                    assert_eq!(k, 2);
                    'L'
                }
            }
            Err(Sibling(k)) => char::from_digit(k as u32, 10).unwrap(),
            x => panic!("{x:?}"),
        };
        (tag, seen)
    };
    for s in [
        "[]",
        "[0]",
        "[0,1]",
        "[0,1,2]",
        "[0,1,2,[]]",
        "[0,1,2,[],4]",
        "[X,",
        "[0,X,",
        "[0,1,X,",
        "[0,1,2,[],X,",
    ] {
        let (tag, seen) = run(s.as_bytes(), 0, 3);
        println!(
            "{s} {tag} {}",
            seen.iter().map(|x| x.0.to_string()).collect::<String>()
        );
    }
    let mut buf = *b"[0,1,2,[],4xx]";
    let mut tags = String::new();
    for a in 0..=255 {
        for b in 0..=255 {
            buf[11] = a;
            buf[12] = b;
            tags.push(run(&buf, 0, 3).0);
        }
    }
    println!("{tags}");
    tags.clear();
    for m in 0..=255 {
        for d in 0..=255 {
            let (tag, seen) = run(b"[0,1,2,[],4]", m, d);
            for (_, mode, left) in seen {
                assert_eq!((mode, left), (m, if m == 0 { d - 1 } else { d }));
            }
            tags.push(tag);
        }
    }
    println!("{tags}");
}
