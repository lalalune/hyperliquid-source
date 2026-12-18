// RE-004 #3908. Only the tag and the byte ranges moved by removal are typed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct Trigger {
    head: [u8; 8],
    above: bool,
    tail: [u8; 79],
}
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct Running {
    head: [u8; 34],
    side: bool,
    tail: [u8; 69],
}
mod l1_map;
use l1_map::{Entry, L1Map};
type Address = [u8; 20];
type Accounts<V> = L1Map<Address, L1Map<u64, V>>;
#[repr(C)]
pub struct State {
    prefix: [u64; 3],
    running: Accounts<Running>,
    triggers: Accounts<Trigger>,
}
#[repr(C, u64)]
pub enum Removed {
    Trigger(Trigger),
    Running(Running),
}
#[repr(u16, align(16))]
pub enum Failure {
    Missing = 212,
    Other([u64; 13]),
}
#[inline(never)]
fn first(state: &mut State, user: &Address, key: u64) -> Option<Trigger> {
    if let Entry::Occupied(mut entry) = state.triggers.entry_ref(user) {
        let result = entry.get_mut().remove(&key);
        if entry.get().is_empty() {
            entry.erase();
        }
        result
    } else {
        None
    }
}
#[inline(never)]
fn both(state: &mut State, user: Address, key: u64) -> Result<Removed, Failure> {
    if let Some(v) = first(state, &user, key) {
        return Ok(Removed::Trigger(v));
    }
    let map = &mut state.running;
    let Some(store) = map.get_mut(&user) else {
        return Err(Failure::Missing);
    };
    let Some(value) = store.remove(&key) else {
        return Err(Failure::Missing);
    };
    if store.is_empty() {
        map.remove(&user);
    }
    Ok(Removed::Running(value))
}
#[inline(never)]
pub fn anchor() {
    std::hint::black_box(both as fn(&mut State, Address, u64) -> _);
}
impl<K: Ord, V> l1_map::OccupiedEntry<'_, K, V> {
    fn erase(self) -> V {
        self.remove_entry().1
    }
}
