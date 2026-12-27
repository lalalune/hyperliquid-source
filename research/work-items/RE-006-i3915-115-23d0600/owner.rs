let e = self.users.entry(*user);
let owner = if SPOT {
    match e {
        l1_map::Entry::Occupied(o) => o.into_mut(),
        l1_map::Entry::Vacant(v) => v.insert(Orders::default()),
    }
} else {
    e.or_default()
};
if owner.active.remove(&i)
