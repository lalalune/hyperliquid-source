// MIT. Exercise occupied-entry removal with the live map type to expose
// its destructor in another compilation unit. Comparison probe only.
#[unsafe(no_mangle)]
pub fn remove_account(t: &mut Tracker, user: User) {
    if let Entry::Occupied(entry) = t.1.entry(user) {
        let (_, orders) = entry.remove_entry();
        drop(orders);
    }
}
fn main() {
    std::hint::black_box(take);
}
