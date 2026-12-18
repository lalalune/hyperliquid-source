#[path = "../RE-001-engine-cleanup-38f92a0/engine.rs"]
mod base;
type Packet = Option<base::Tagged>;

// Six output words from the registration boundary. Their type remains open.
pub struct Output(Packet, [u64; 6]);
const _: () = assert!(size_of::<Output>() == 0x450);

unsafe extern "Rust" {
    fn register(name: &str, value: &str) -> [u64; 6];
}

#[inline(always)]
fn with_label(value: Packet) -> Output {
    let kept = value.map_or(None, Some);
    let label = unsafe { register("abci_engine", &kept.is_none().to_string()) };
    Output(kept, label)
}

#[inline(never)]
pub fn fill(value: Packet) -> Output {
    with_label(value)
}

#[inline(never)]
pub fn entry() {
    base::entry();
    std::hint::black_box(fill as fn(Packet) -> Output);
}
