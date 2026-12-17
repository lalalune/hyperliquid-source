use std::io::{Read, Seek, SeekFrom};
#[path = "../../../../src/bincode-fork/src/calendar.rs"]
mod calendar;

fn main() {
    let mut elf = std::fs::File::open("artifacts/node/115/hl-node").unwrap();
    let mut tables = [0u8; 801];
    elf.seek(SeekFrom::Start(0x46bcaa)).unwrap();
    elf.read_exact(&mut tables).unwrap();
    let (leaps, flags) = tables.split_at(401);
    let first = -95_746_129;
    let mut day = first;
    for year in -262143i32..=262142 {
        let i = year.rem_euclid(400) as usize;
        let length = 365 + u32::from(leaps[i + 1] - leaps[i]);
        for ordinal in 1..=length {
            let expected = ((year as u32) << 13) | (ordinal << 4) | u32::from(flags[i]);
            assert_eq!(calendar::packed_date(day), expected, "CE day {day}");
            if ordinal == 1 || ordinal == length || (-400..400).contains(&year) {
                assert_eq!(reference::node115_date_from_ce_days(day), expected);
            }
            day += 1;
        }
    }
    assert_eq!(day, 95_745_400);
    for d in [
        i32::MIN,
        first - 1,
        day,
        i32::MAX - 365,
        i32::MAX - 364,
        i32::MAX,
    ] {
        assert_eq!(calendar::packed_date(d), 0);
        assert_eq!(reference::node115_date_from_ce_days(d), 0);
    }
    println!(
        "first={first} last={} admitted={} outside=6",
        day - 1,
        day - first
    );
}
