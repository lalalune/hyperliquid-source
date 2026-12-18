// SPDX-License-Identifier: MIT
use std::fmt;
pub trait Expected: Sync { fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result; }
pub struct SetUpdate;
impl Expected for SetUpdate {
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("struct SignValidatorSetUpdateAction")
    }
}
#[no_mangle]
pub static VISITOR: &dyn Expected = &SetUpdate;
#[cfg(test)]
struct DisplayExpected;
#[cfg(test)]
impl fmt::Display for DisplayExpected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { VISITOR.expecting(f) }
}
#[cfg(not(test))]
fn main() { std::hint::black_box(VISITOR); }
#[cfg(test)]
mod tests {
    use super::*;
    use fmt::Write;
    struct Sink { capacity: usize, calls: usize, text: String }
    impl fmt::Write for Sink {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.calls += 1;
            if s.len() > self.capacity { return Err(fmt::Error); }
            self.text.push_str(s); Ok(())
        }
    }
    #[test]
    fn boundary_and_error_propagation() {
        let expected = "struct SignValidatorSetUpdateAction";
        for capacity in [0, 1, expected.len()-1, expected.len(), expected.len()+1, usize::MAX] {
            let mut sink = Sink { capacity, calls: 0, text: String::new() };
            let result = write!(&mut sink, "{:>80.2}", DisplayExpected);
            assert_eq!(result.is_ok(), capacity >= expected.len());
            assert_eq!(sink.calls, 1);
            assert_eq!(sink.text, if capacity >= expected.len() { expected } else { "" });
        }
    }
}
