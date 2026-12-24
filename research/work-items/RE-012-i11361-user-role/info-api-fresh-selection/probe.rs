use info_api::{
    response::extended::UserRoleReply::*,
    user_role::{fresh_role, RoleState},
};
use std::cell::Cell;
type Key = [u8; 20];
struct State {
    rows: [Option<Key>; 4],
    visited: Cell<u16>,
}
impl State {
    fn hit(&self, n: usize, key: &Key) -> bool {
        self.visited.set(self.visited.get() * 10 + n as u16 + 1);
        self.rows[n].as_ref() == Some(key)
    }
}
impl RoleState for State {
    fn agent_owner(&self, k: &Key) -> Option<Key> {
        self.hit(0, k)
            .then_some(std::array::from_fn(|i| 240 - i as u8))
    }
    fn contains_vault(&self, k: &Key) -> bool {
        self.hit(1, k)
    }
    fn sub_account_master(&self, k: &Key) -> Option<Key> {
        self.hit(2, k)
            .then_some(std::array::from_fn(|i| 99 + i as u8))
    }
    fn contains_user(&self, k: &Key) -> bool {
        self.hit(3, k)
    }
}
fn main() {
    let key: Key = std::array::from_fn(|i| i as u8);
    for mask in 0..16 {
        for flip in 0..=21 {
            let mut other = key;
            if flip < 20 {
                other[flip] ^= 128;
            }
            let rows = std::array::from_fn(|n| {
                if mask & (1 << n) != 0 {
                    Some(key)
                } else if flip == 21 {
                    None
                } else {
                    Some(other)
                }
            });
            let state = State {
                rows,
                visited: Cell::new(0),
            };
            let mut bytes = vec![];
            match fresh_role(&state, &key) {
                Agent { user } => {
                    bytes.push(2);
                    bytes.extend(user);
                }
                Vault => bytes.push(3),
                SubAccount { master } => {
                    bytes.push(4);
                    bytes.extend(master);
                }
                User => bytes.push(1),
                Missing => bytes.push(0),
            }
            println!(
                "{mask} {flip} {} {}",
                state.visited.get(),
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
        }
    }
}
