//! Stand-in for the occurrence counter 0x1563d10: only its boundary matters.
use std::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Site {
    pub fln: &'static str,
    pub line: u32,
}

#[inline(never)]
pub fn occurrence(site: Site, now: Instant) -> Option<usize> {
    std::hint::black_box((site.fln, site.line, now));
    std::hint::black_box(None)
}
