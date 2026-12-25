//! Stand-in for the occurrence counter 0x1563d10: only its boundary matters.
use std::time::Instant;

#[derive(Clone, Copy)]
pub struct Site {
    pub fln: &'static str,
    pub line: u32,
}

#[inline(never)]
pub fn occurrence(site: Site, now: Instant) -> Option<usize> {
    std::hint::black_box((site.fln, site.line, now));
    std::hint::black_box(None)
}
impl From<&'static std::panic::Location<'static>> for Site {
    #[inline]
    fn from(at: &'static std::panic::Location<'static>) -> Self { Site { fln: at.file(), line: at.line() } }
}
