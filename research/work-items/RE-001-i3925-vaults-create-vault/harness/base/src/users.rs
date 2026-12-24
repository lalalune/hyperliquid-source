use crate::User;
use indexmap::IndexMap;

pub struct Users(IndexMap<User, [u64; 15]>);

impl Users {
    pub fn has(&self, u: User) -> bool {
        self.0.contains_key(&u)
    }
    /// Harness only: further uses of the map, so its hash and probe functions stay out of line.
    #[inline(never)]
    pub fn other(&mut self, u: User) -> usize {
        self.0.swap_remove(&u);
        self.0.insert(u, [0; 15]);
        self.0.get(&User([3; 20])).map_or(0, |x| x[1] as usize)
    }
}
