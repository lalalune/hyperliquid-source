// SPDX-License-Identifier: MIT
use std::fmt;
// Minimal ABI witness: one formatting method and a zero-sized visitor.
// This is not a claim to recover Serde's entire Visitor trait.
pub trait Expectation: Sync { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result; }
pub struct FinalizedSetVisitor;
impl Expectation for FinalizedSetVisitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("struct VoteEthFinalizedValidatorSetUpdateAction")
    }
}
#[no_mangle]
pub static EXPECTATION: &dyn Expectation = &FinalizedSetVisitor;
impl fmt::Display for FinalizedSetVisitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { Expectation::fmt(self, f) }
}
#[cfg(test)] mod tests {
    use super::*;
    use std::fmt::Write;
    struct Sink { remaining: usize, written: usize }
    impl Write for Sink {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            if s.len() > self.remaining { return Err(fmt::Error); }
            self.remaining -= s.len(); self.written += s.len(); Ok(())
        }
    }
    #[test] fn literal_and_layout() {
        assert_eq!(format!("{}", FinalizedSetVisitor), "struct VoteEthFinalizedValidatorSetUpdateAction");
        assert_eq!(std::mem::size_of::<FinalizedSetVisitor>(), 0);
        assert_eq!(std::mem::align_of::<FinalizedSetVisitor>(), 1);
    }
    #[test] fn output_boundaries_and_error() {
        for capacity in [0, 1, 46, 47, 48, 128] {
            let mut sink = Sink { remaining: capacity, written: 0 };
            let result = write!(&mut sink, "{}", FinalizedSetVisitor);
            assert_eq!(result.is_ok(), capacity >= 47);
            assert_eq!(sink.written, if capacity >= 47 {47} else {0});
        }
    }
}
