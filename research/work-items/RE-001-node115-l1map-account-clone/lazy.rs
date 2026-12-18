//! MIT. Retain two L1Map users of Account::clone. Linear lookup models the IndexMap call boundary only.
use model::{Account, l1_map::Entry};
use std::sync::LazyLock;
type Key = [u8; 20];
static EMPTY: LazyLock<Account> = LazyLock::new(Account::default);
#[repr(C)]
pub struct Context {
    prefix: [u64; 12],
    users: Vec<(Key, Account)>,
}
use helpers::*;
mod helpers {
    use super::*;
    #[inline(never)]
    pub fn lookup<'a>(users: &'a Vec<(Key, Account)>, key: &Key) -> Option<&'a Account> {
        users.iter().find(|r| r.0 == *key).map(|r| &r.1)
    }
}
#[repr(C)]
pub struct Request {
    prefix: [u64; 7],
    key: Key,
}
type Slot<'a> = Entry<'a, Key, Account>;
#[unsafe(no_mangle)]
pub fn retain(c: &Context, q: &Request, k: &Key) {
    std::hint::black_box(lookup as *const ());
    fn keep<F: FnOnce() -> Account>(_: F) {
        std::hint::black_box(
            Slot::or_insert_with::<F> as fn(Slot<'static>, F) -> &'static mut Account,
        );
    }
    keep(move || {
        let key = q.key;
        lookup(&c.users, &key).unwrap_or(&EMPTY).clone()
    });
    keep(move || {
        let key = *k;
        lookup(&c.users, &key).unwrap_or(&EMPTY).clone()
    });
}
fn main() {
    std::hint::black_box(retain as *const ());
}
