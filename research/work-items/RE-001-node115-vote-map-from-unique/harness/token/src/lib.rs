//! Token number in a crate of its own. The crate is built without optimisation, so the comparison
//! is a call until link time and the callers see it only then.
#[derive(Clone, Eq, PartialOrd, Ord)]
pub struct Token(pub u64);

impl PartialEq for Token {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
