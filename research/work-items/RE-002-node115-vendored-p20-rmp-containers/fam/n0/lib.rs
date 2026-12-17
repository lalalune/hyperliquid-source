//! Users of the named wrappers, one module each, so their codegen units differ from the one that holds the
//! rmp-serde generics and the wrapper serializers keep their name argument.
pub mod fees;
pub mod levels;
pub mod many;
pub mod nested;
pub mod oracle;
pub mod sides;
pub mod spot;
pub mod texts;
pub mod triple;
pub mod wrap;

/// Instantiated here for the split binary, or in the calling crate for the joined one.
pub fn run() {
    body::<()>()
}
pub fn body<T>() {
    p20_rmp::hosts::<fees::Fees>(Default::default);
    p20_rmp::hosts::<levels::Levels>(Default::default);
    p20_rmp::hosts::<many::Many>(Default::default);
    p20_rmp::hosts::<nested::Nested>(Default::default);
    p20_rmp::hosts::<oracle::Oracle>(Default::default);
    p20_rmp::hosts::<sides::Window>(Default::default);
    p20_rmp::hosts::<spot::Pair>(Default::default);
    p20_rmp::hosts::<texts::Bbo>(Default::default);
    p20_rmp::hosts::<triple::Names>(Default::default);
}
