// Minimal stand-in for the three accessor results.
pub struct Gas(u64, u64, i64);
impl Gas {
    fn remaining(&self) -> u64 { self.0 }
    fn reservoir(&self) -> u64 { self.1 }
    fn refunded(&self) -> i64 { self.2 }
}
#[no_mangle]
pub fn probe(gas: &Gas) -> u64 {
    // INSERT
    reimbursable
}
