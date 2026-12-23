use std::hint::black_box;
use std::sync::Arc;

/// Observed archive point-read capture layout (44 bytes).
#[repr(C)]
pub struct Capture {
    pub prefix: Vec<u8>,
    pub db: Arc<u64>,
    pub height: u64,
    pub extra: u32,
}

/// Observed archive point-read output layout (0x3d8 bytes) with non-trivial Drop.
#[repr(C)]
pub struct Output {
    pub payload: [u8; 0x3d0],
    pub tag: u64,
}

impl Drop for Output {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self.tag);
    }
}

pub fn make_point(capture: Capture) -> impl FnOnce() -> Output {
    move || run_point(capture)
}

#[inline(never)]
fn run_point(capture: Capture) -> Output {
    black_box(capture);
    black_box(Output {
        payload: [0; 0x3d0],
        tag: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_sizes() {
        assert_eq!(size_of::<Capture>(), 48);
        assert_eq!(size_of::<Output>(), 0x3d8);
    }
}
