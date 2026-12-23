use codec::{DisabledState, JsonError::*, UnitError};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (budget, s) = line.split_once(' ').unwrap();
        let mut depth = budget.parse::<u8>().ok();
        let data: Vec<_> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        let mut pos = 1;
        let code = match DisabledState::read_json(
            std::str::from_utf8(&data).unwrap(),
            &mut pos,
            &mut depth,
        ) {
            Ok(tag) => 100 + tag as i32,
            Err(EofValue | Unit(UnitError::Eof)) => 5,
            Err(ExpectedVariant | ExpectedEnd) => 10,
            Err(DepthLimit) => 24,
            Err(Identifier(_)) => -2,
            Err(Unit(UnitError::InvalidLiteral)) => 9,
            Err(Unit(UnitError::OtherType)) => -1,
            Err(EofObject) => 3,
        };
        println!("{} {} {}", code, pos, depth.map(i32::from).unwrap_or(-1));
    }
}
