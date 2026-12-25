pub mod health;
pub mod user_state;

pub fn anchor() {
    user_state::anchor();
}
