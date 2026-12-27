//! Replies of the executed actions.
pub type User = [u8; 20];

pub enum Detail<E> { A([u8; 40]), B, C, D, E(E) }

pub enum Reply<E> {
    A(Vec<Detail<E>>), B(Vec<Option<E>>), C([u8; 32]), D(Vec<u64>), E(Option<E>), F(Option<E>),
    G, H, I, J, K, L, M(Vec<String>), N, O,
}

pub struct Outcome {
    pub reply: Result<Reply<String>, String>,
    pub user: Option<User>,
}

/// Hash of the signed actions and one outcome per action.
pub type Bundle = ([u8; 32], Vec<Outcome>);
