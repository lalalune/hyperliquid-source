//! The name pair of an outcome or a question.
use crate::text::Text;

/// A name and a description. A struct, not a pair: the node clones both strings before it stores
/// either one, which a derived struct `clone` does and the tuple `clone` does not.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NameAndDescription {
    pub name: Text,
    pub description: Text,
}

crate::filler!(filler);
#[cfg(feature = "names-unit")]
crate::user!(user);
