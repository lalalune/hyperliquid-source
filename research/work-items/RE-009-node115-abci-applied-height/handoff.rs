#[repr(C)]
struct Engine<'a> {
    tag: u32,
    other: [u8; 0x44c],
    state: &'a mut u64,
}
unsafe extern "Rust" {
    safe fn worker(state: &mut &mut u64, enabled: bool) -> [u64; 9];
}
#[unsafe(no_mangle)]
fn handoff(engine: &mut Engine) -> [u64; 9] {
    worker(&mut engine.state, engine.tag == 2)
}
