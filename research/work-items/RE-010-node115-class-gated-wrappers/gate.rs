//! Checks in their own codegen unit. ThinLTO inlines them.
use crate::{inner, types::*};

#[inline(always)]
fn allowed(s: &State, user: User) -> bool {
    let account = if cfg!(direct) {
        inner::account(s, user)
    } else {
        s.accounts.get(&user).unwrap_or(unsafe { &inner::DEFAULT })
    };
    let class = account.class;
    if class == Class::E { s.portfolio } else { s.unified || class < Class::D }
}
pub fn class(s: &State, user: User) -> Check {
    if allowed(s, user) { Ok(()) } else { Err(Error::Class) }
}
pub fn fits(text: &String) -> bool {
    text.len().min(101) != 101
}
pub fn short(text: &String) -> Check {
    if text.len().min(101) == 101 { Err(Error::Long(text)) } else { Ok(()) }
}
pub fn within(text: &String) -> Result<&String, Error> {
    if text.len().min(101) == 101 { Err(Error::Long(text)) } else { Ok(text) }
}
/// The slice keeps the length bound, so no overflow check remains.
pub fn copy(text: &String) -> String {
    text[..text.len()].to_owned()
}
