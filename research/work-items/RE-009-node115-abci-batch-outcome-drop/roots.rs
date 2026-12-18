// RE-009 #3923. Instantiate the batch-fold probe's exact Outcome type.
const _: () = {
    assert!(size_of::<Outcome>() == 64);
    assert!(size_of::<(Outcome, usize)>() == 72);
    assert!(size_of::<Detail<String>>() == 48);
    assert!(size_of::<Option<String>>() == 24);
    assert!(std::mem::offset_of!(Outcome, reply) == 0);
};

fn main() {
    use std::ptr::drop_in_place;
    black_box(drop_in_place::<Outcome> as *const ());
    black_box(drop_in_place::<Vec<(Outcome, usize)>> as *const ());
    black_box(drop_in_place::<Vec<Outcome>> as *const ());
    black_box(drop_in_place::<std::vec::IntoIter<(Outcome, usize)>> as *const ());
}
