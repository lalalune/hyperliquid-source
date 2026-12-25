use decimal::{HeaderRing, LiteralBuffer};
fn main() {
    let constants: Vec<_> = std::env::args()
        .skip(1)
        .map(|s| u8::from_str_radix(&s, 16).unwrap())
        .collect();
    let [
        length,
        delta,
        threshold,
        offset,
        limit,
        last_offset,
        last_limit,
        error,
        fail_tag,
        hundreds,
        scale,
        ok_tag,
    ] = constants[..]
    else {
        panic!()
    };
    let ring = HeaderRing {
        capacity: 0,
        base: 0,
        head: 0,
        length: 0,
    };
    let mut accepted = 0;
    let mut cases = 0;
    let mut check = |input: &[u8], owner: u64| {
        let v = &input[2..input.len() - 1];
        let mut b = LiteralBuffer {
            data: 4096,
            length: input.len() as u64,
            capacity: input.len() as u64,
            cursor: 0,
            owner,
            references: 4,
        };
        let mut out = [0xa5; 65];
        let mut want = out;
        let expected = if v.len() == length as usize
            && v[0].wrapping_add(delta) >= threshold
            && v[1].wrapping_add(offset) < limit
            && v[2].wrapping_add(last_offset) < last_limit
        {
            let code = v[0].wrapping_add(hundreds) as u16 * scale as u16
                + (v[1].wrapping_add(offset) * 10) as u16
                + v[2].wrapping_add(last_offset) as u16;
            want[..2].copy_from_slice(&code.to_le_bytes());
            want[64] = ok_tag;
            accepted += 1;
            Ok(code)
        } else {
            want[0] = error;
            want[64] = fail_tag;
            Err(error)
        };
        assert_eq!(
            b.write_indexed_status(input, input[0] & 64 != 0, ring, 8192, &mut out),
            Some(expected),
            "{input:?}"
        );
        assert_eq!(out, want);
        assert_eq!(
            (b.data, b.length, b.capacity, b.cursor),
            (4095 + input.len() as u64, 1, 1, 0)
        );
        assert_eq!(
            (b.owner, b.references),
            if owner == 1 { (8192, 1) } else { (owner, 4) }
        );
        cases += 1;
    };
    for a in 0..=255 {
        for b in 0..=255 {
            for c in 0..=255 {
                check(&[8, 3, a, b, c, 0xaa], 4096);
            }
        }
    }
    for id in 8..=14 {
        for lead in [0, 16, 64] {
            for owner in [1, 4096] {
                for v in [
                    b"".as_slice(),
                    b"1",
                    b"99",
                    b"099",
                    b"100",
                    b"999",
                    b"1000",
                    b"200 ",
                    b"2\0\xff",
                ] {
                    let mut input = vec![lead + id, v.len() as u8];
                    input.extend(v);
                    input.push(0xaa);
                    check(&input, owner);
                }
            }
        }
    }
    assert_eq!((cases, accepted), ((1 << 24) + 378, 984));
    for input in [[0, 0], [7, 0], [79, 0], [8, 128], [8, 3]] {
        let before = LiteralBuffer {
            data: 8,
            length: 2,
            capacity: 2,
            cursor: 0,
            owner: 1,
            references: 0,
        };
        let mut b = before;
        let mut out = [0xaa; 65];
        assert_eq!(
            b.write_indexed_status(&input, input[0] & 64 != 0, ring, 8192, &mut out),
            None
        );
        assert_eq!((b, out), (before, [0xaa; 65]));
    }
    println!("{cases} cases including {accepted} successes plus five exclusions passed");
}
