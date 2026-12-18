// Layout carriers for the out-of-line element encoders.
#[derive(Clone, Serialize)]
pub struct Levels {
    levels: std::collections::VecDeque<(u64, u64)>,
}
#[derive(Clone, Serialize)]
pub struct Leg {
    x: u64,
    y: u64,
}
const _: () = assert!(std::mem::size_of::<Levels>() == 32 && std::mem::size_of::<Leg>() == 16);
