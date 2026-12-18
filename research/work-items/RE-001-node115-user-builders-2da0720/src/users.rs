
pub struct User(pub [u8; 20]);

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct TokenName(pub String);

pub fn names(v: Vec<(TokenName, User)>) -> Option<small_map::SmallMap<TokenName, User>> {
    small_map::build(v)
}

pub fn strings(v: Vec<(String, User)>) -> Option<small_map::SmallMap<String, User>> {
    small_map::build(v)
}
