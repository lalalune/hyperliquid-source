use node115_modify_window_admission::amount::*;
use std::cell::RefCell;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let data = line.unwrap();
        let mut values = data.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut next = || values.next().unwrap();
        let (s, d, marker, ceiling, used, balance, total, reserved) = (
            next(),
            next(),
            next(),
            next(),
            next(),
            next(),
            next(),
            next(),
        );
        let trace = RefCell::new(String::new());
        let log = |c| trace.borrow_mut().push(c);
        let result = available(
            7,
            (s != 0).then_some(s),
            (d != 0).then_some(d),
            |i| {
                log(char::from_digit(i as u32, 10).unwrap());
                (i < 5).then_some(Row {
                    token: if i == 2 { 7 + (1 << 32) } else { 7 },
                    marker: marker as i64,
                    ceiling: ceiling as i64,
                    used: used as i64,
                    mode: 239,
                })
            },
            |i, k, m| {
                assert_eq!((i, k, m), (s, 4, 239));
                log('B');
                balance as i64
            },
            |t| {
                assert_eq!(t, 7);
                log('S');
                Some([total, reserved])
            },
            |n| {
                log(match n {
                    Notice::CeilingOverflow => 'O',
                    Notice::SpotUnderflow => 'U',
                    Notice::TokenMismatch => 'T',
                })
            },
        );
        println!("{} {:?}", trace.into_inner(), result);
    }
}
