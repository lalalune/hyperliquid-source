pub mod attempts;
pub mod capped;
pub mod company;
pub mod health;
pub mod types;

#[inline(never)]
pub fn anchor() {
    company::anchor();
    capped::anchor();
    attempts::anchor();
}
