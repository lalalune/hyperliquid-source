// MIT. The one-field newtype preserves the scalar representation on a normal
// sequence. A copied byte's U8Deserializer instead sees a newtype visitor.
#[derive(De, Copy, Clone, Eq, PartialEq, PartialOrd, Ord)]
pub struct Perp(pub usize);
