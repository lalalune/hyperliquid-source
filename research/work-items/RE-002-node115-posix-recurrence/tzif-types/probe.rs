mod posix_recurrence;
mod tz_info;
enum MappedLocalTime<T> {
    None,
    Single(T),
    Ambiguous(T, T),
}
fn main() {
    let mut counts = [0usize; 2];
    let mut check = |offset: i32, dst: u8, idx: u8, pool: &[u8], std: &[u8], ut: &[u8]| {
        let mut data = vec![0; 20];
        data[..4].copy_from_slice(b"TZif");
        for n in [ut.len(), std.len(), 0, 0, 1, pool.len()] {
            data.extend((n as u32).to_be_bytes());
        }
        data.extend(offset.to_be_bytes());
        data.extend([dst, idx]);
        data.extend(pool);
        data.extend(std);
        data.extend(ut);
        let actual = posix_recurrence::TzifBlock::select(&data)
            .unwrap()
            .local_types()
            .map(|v| v[0]);
        tz_info::expected(&data, actual);
        counts[actual.is_some() as usize] += 1;
    };
    for a in 0..=255 {
        for b in 0..=255 {
            check(-3600, 1, 0, b"ABC\0", &[a], &[b]);
            check(0, a, b, b"ABCDEFG\0\0bad_\0END", &[], &[]);
        }
        check(1, 0, 0, b"\0", &[], &[a]);
        check(1, 0, 0, b"\0", &[a], &[]);
        for len in 0..=10 {
            for i in 0..=len {
                let mut pool = vec![b'x'; len + 1];
                pool[len] = 0;
                pool[i] = a;
                check(1, 0, 0, &pool, &[], &[]);
            }
        }
        for offset in [i32::MIN, i32::MIN + 1, -1, 0, 86400, i32::MAX] {
            let mut pool = vec![0xff; 255];
            pool.extend(b"+13-abc\0");
            check(offset, 0, a, &pool, &[], &[]);
        }
    }
    println!("rejected / accepted {counts:?}");
}
