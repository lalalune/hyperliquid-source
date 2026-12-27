pub mod attempts;
pub mod callers;
pub mod capped;
pub mod company;
pub mod health;
mod retry;
pub mod types;

#[inline(never)]
pub fn anchor() {
    company::anchor();
    capped::anchor();
    attempts::anchor();
    callers::anchor();
}
