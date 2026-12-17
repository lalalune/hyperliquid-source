use prefix::{step, CursorState};
fn main() {
    let r = step(CursorState { pointer: 0x1278, remaining: 0 }, 0xc0, 0xa7, 0x64b0270);
    assert_eq!(r.output.pair, Some([0xa7, 0x40]));
}
