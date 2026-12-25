//! A task that follows a peer. Only the machine code of its destructor is compared; nothing is run.
mod follow;
mod limit;
mod parts;
mod weight;
#[inline(never)]
pub fn users() {
    weight::users();
    follow::users();
}
