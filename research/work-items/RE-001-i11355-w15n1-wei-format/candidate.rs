// SPDX-License-Identifier: MIT
use std::fmt;
struct Name(&'static str);
impl fmt::Display for Name {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.pad(self.0) }
}
#[no_mangle]
#[inline(never)]
pub fn wei_format(value: &u64, writer: &mut fmt::Formatter<'_>) -> fmt::Result {
    let name = Name("Wei");
    write!(writer, "{}({}", name, { *value })?;
    write!(writer, ")")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;
    struct Wei(u64);
    impl fmt::Display for Wei {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { wei_format(&self.0, f) }
    }
    #[test]
    fn decimal_boundaries() {
        let mut values = vec![0, 1, u64::MAX, u64::MAX - 1, 1 << 63];
        let mut n = 10u64;
        loop {
            values.extend([n - 1, n, n + 1]);
            match n.checked_mul(10) { Some(next) => n = next, None => break }
        }
        for n in values {
            assert_eq!(format!("{}", Wei(n)), format!("Wei({n})"));
            assert_eq!(format!("{:>30.2}", Wei(n)), format!("Wei({n})"));
        }
    }
    struct Sink { fail: usize, calls: usize, parts: Vec<String> }
    impl Write for Sink {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.calls += 1;
            if self.calls == self.fail { return Err(fmt::Error); }
            self.parts.push(s.to_owned());
            Ok(())
        }
    }
    #[test]
    fn every_write_failure_stops_and_propagates() {
        for n in [0, 9, 10, u64::MAX] {
            let mut ok = Sink { fail: usize::MAX, calls: 0, parts: vec![] };
            write!(&mut ok, "{}", Wei(n)).unwrap();
            assert_eq!(ok.parts, ["Wei".to_owned(), "(".to_owned(), n.to_string(), ")".to_owned()]);
            for fail in 1..=ok.calls {
                let mut sink = Sink { fail, calls: 0, parts: vec![] };
                assert!(write!(&mut sink, "{}", Wei(n)).is_err());
                assert_eq!(sink.calls, fail);
                assert_eq!(sink.parts, ok.parts[..fail-1]);
            }
        }
    }
}
