// MIT. Independently authored from the observed formatter contract.
use std::fmt;
#[no_mangle]
#[inline(never)]
pub fn expected_string(_: &(), f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("a string")
}
struct Expected;
impl fmt::Display for Expected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { expected_string(&(), f) }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;
    #[test] fn output_and_options() {
        assert_eq!(format!("{}", Expected), "a string");
        assert_eq!(format!("{:>20}", Expected), "a string");
        assert_eq!(format!("{:.0}", Expected), "a string");
        assert_eq!(format!("{:💡^20.3}", Expected), "a string");
    }
    struct Sink { calls: usize, fail: bool, seen: String }
    impl fmt::Write for Sink {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.calls += 1; self.seen.push_str(s);
            if self.fail { Err(fmt::Error) } else { Ok(()) }
        }
    }
    #[test] fn sink_result_and_single_write() {
        for fail in [false, true] {
            let mut sink = Sink { calls: 0, fail, seen: String::new() };
            assert_eq!(write!(sink, "{}", Expected).is_err(), fail);
            assert_eq!(sink.calls, 1); assert_eq!(sink.seen, "a string");
        }
    }
}
fn main() { println!("{}", Expected); }
