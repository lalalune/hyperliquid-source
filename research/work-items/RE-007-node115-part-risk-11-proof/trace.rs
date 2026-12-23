use node115_margin_row::{backstop, maintenance, SelectedRow};
use std::{cell::RefCell, io::BufRead, num::NonZeroU8};

struct Row {
    fields: [u64; 4],
    trace: RefCell<String>,
}
impl SelectedRow for Row {
    fn leverage(&self) -> NonZeroU8 {
        self.trace.borrow_mut().push('L');
        NonZeroU8::new(self.fields[0].try_into().unwrap()).unwrap()
    }
    fn deduction(&self) -> u64 {
        self.trace.borrow_mut().push('D');
        self.fields[1]
    }
    #[inline(never)]
    fn report(&mut self, kind: u8, file: &'static str, line: u32) {
        use std::fmt::Write;
        write!(self.trace.get_mut(), "[{kind},{file},{line}]").unwrap();
        self.fields.rotate_left(2);
    }
}
#[inline(never)]
#[no_mangle]
fn selected(n: u64, second: bool, row: &mut Row) -> u64 {
    if second {
        backstop(n, row)
    } else {
        maintenance(n, row)
    }
}
fn main() {
    for line in std::io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let mut row = Row {
            fields: v[2..].try_into().unwrap(),
            trace: RefCell::default(),
        };
        let value = selected(v[1], v[0] != 0, &mut row);
        println!("{value} {}", row.trace.into_inner());
    }
}
