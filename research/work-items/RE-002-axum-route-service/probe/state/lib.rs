use std::sync::Arc;
#[derive(Clone)]
pub struct Shared {
    pub state: Arc<(u64, String)>,
    pub caches: Arc<(u64, Vec<String>)>,
    pub limits: Arc<Limits>,
}

pub struct Owner;
pub struct Limits;
pub fn release_owner(owner: Arc<Owner>) {
    drop(owner)
}
pub fn release_state(shared: Shared) {
    drop(shared)
}
