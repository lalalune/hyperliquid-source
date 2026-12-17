fn empty_tracker() -> Tracker {
    Tracker(Queue::new(), Users::Small(Default::default()))
}
unsafe fn lookup(users: &mut Users, user: User) -> Entry {
    assert_eq!(user, [8; 20]);
    Entry(users, [Pad::uninit(); 7])
}
unsafe fn resolve(entry: &mut Entry) -> *mut Users {
    entry.0
}
fn stored(users: &Users, id: u64) -> Option<&Order> {
    match users {
        Users::Small(q) => q.iter().find(|x| x.0 == id).map(|x| &x.1),
        Users::Large(t) => t.get(&id),
    }
}
