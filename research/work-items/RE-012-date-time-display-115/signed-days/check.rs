use signed_days::shift_date;
fn main() {
    let bytes = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let start = |y: usize| 365 * y as i64 + i64::from(bytes[y]);
    let pack = |year: i64, ordinal: i64| {
        ((year as u32) << 13)
            | ((ordinal as u32) << 4)
            | u32::from(bytes[401 + year.rem_euclid(400) as usize])
    };
    let years: Vec<_> = (0..400).collect();
    let reference = |count: i64| {
        let day = count.rem_euclid(146097);
        let y = years.partition_point(|&i| start(i) <= day) - 1;
        let year = count.div_euclid(146097) * 400 + y as i64;
        if (-262143..=262142).contains(&year) {
            pack(year, day - start(y) + 1)
        } else {
            0
        }
    };
    let mut n = 0;
    for cycle in [-1, 0] {
        for y in 0..400 {
            for day in start(y)..start(y + 1) {
                let input = pack(cycle * 400 + y as i64, day - start(y) + 1);
                for delta in [-146098, -366, -1, 0, 1, 366, 146098, i32::MAX, i32::MIN] {
                    assert_eq!(
                        shift_date(input, delta),
                        reference(cycle * 146097 + day + i64::from(delta))
                    );
                    n += 1;
                }
            }
        }
    }
    for year in -262143i64..=262142 {
        let first = year.div_euclid(400) * 146097 + start(year.rem_euclid(400) as usize);
        assert_eq!(shift_date(pack(year, 1), -1), reference(first - 1));
        n += 1;
    }
    assert_eq!(shift_date(pack(262142, 365), 1), 0);
    assert_eq!(shift_date(0x1fff, -510), 31);
    assert_eq!(shift_date(0, 1), 16);
    assert_eq!(shift_date(0x16d0, 1), 0x16e0);
    assert_eq!(shift_date(0x16d8, 1), reference(365));
    std::panic::set_hook(Box::new(|_| {}));
    assert!(std::panic::catch_unwind(|| shift_date(0, -1)).is_err());
    println!(
        "calendar comparisons {n}, max-date rejection, four raw fast/slow controls and cycle underflow passed"
    );
}
