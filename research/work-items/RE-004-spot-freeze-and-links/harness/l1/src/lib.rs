pub mod error;
pub mod exchange;
pub mod impl_spot_deploy;
pub mod spot_clearinghouse;
pub mod spot_meta;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct User(pub [u8; 20]);
