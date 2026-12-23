mod posix_recurrence;
mod tz_info;
enum MappedLocalTime<T> {
    None,
    Single(T),
    Ambiguous(T, T),
}
const TIMES: [i64; 2] = [1704067200, 1720000000];
fn block(version: u8) -> Vec<u8> {
    let mut v = vec![0; 44];
    v[..4].copy_from_slice(b"TZif");
    v[4] = version;
    v[39] = 1;
    v[43] = 4;
    v.extend_from_slice(b"\0\0\x04\xd2\0\0ABC\0");
    v
}
fn main() {
    use posix_recurrence::PosixOffset;
    let mut counts = [0; 3];
    let mut verify = |footer: &[u8]| {
        for version in [b'2', b'3'] {
            let data = [block(version), block(version), footer.to_vec()].concat();
            let got = PosixOffset::from_tzif_footer(footer, version == b'3');
            counts[match got {
                Err(_) => 0,
                Ok(None) => 1,
                Ok(Some(_)) => 2,
            }] += 1;
            let offsets = got
                .ok()
                .map(|zone| TIMES.map(|t| zone.map_or(1234, |z| z.offset_at_utc(t).unwrap())));
            assert_eq!(tz_info::expected(&data), offsets, "{version} {footer:?}");
        }
    };
    for seed in [
        b"\n".as_slice(),
        b"\n \t\r\x0c\n",
        b"\nUTC0\n",
        b"\n EST5EDT,M3.2.0,M11.1.0 \n",
        b"\nEST5EDT,J60/-1,J300/26\n",
        b"\n:ABC0\n",
        b"\n\xc2\xa0UTC0\n",
    ] {
        verify(seed);
        for i in 0..seed.len() {
            verify(&seed[..i]);
            let mut changed = seed.to_vec();
            for byte in 0..=255 {
                changed[i] = byte;
                verify(&changed);
            }
        }
    }
    println!("rejected / blank / rule {counts:?}");
}
