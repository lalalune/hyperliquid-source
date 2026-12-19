type Validator = action::CValidator;
pub struct Quorum(f64, f64);
pub struct State(
    bool,
    L1Map<(), (L1Map<Validator, ()>, L1Map<Validator, ()>)>,
);
pub struct InnerVotes(String, Quorum, L1Map<(), State>);
pub struct Stakes(L1Map<Validator, u64>, f64);
pub struct Tracker([u32; 3], InnerVotes, bool, Stakes);
const _: () = assert!(size_of::<Tracker>() == 128);
