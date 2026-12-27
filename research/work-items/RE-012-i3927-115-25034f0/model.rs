// RE-012 #3927. Abstract events for one unwind with successful cleanups.
// Addresses are call sites, not source-level type identities.
#[derive(Clone, Copy, PartialEq)]
enum Stage {
    BeforeName,
    NameOnly,
    Identity,
    WithClone,
    ReadObserver,
}

// Event codes 1..9: clone, read, id, name, release, slow, limit_a8, limit_88, resume.
const fn cleanup(stage: Stage, nonempty: bool, last: bool) -> [u8; 8] {
    use Stage::*;
    let mut events = [0; 8];
    let mut idx = 0;
    macro_rules! emit {
        ($event:expr) => {{
            events[idx] = $event;
            idx += 1;
        }};
    }
    match stage {
        WithClone => emit!(1),
        ReadObserver => emit!(2),
        _ => {}
    }
    if matches!(stage, Identity | WithClone | ReadObserver) {
        emit!(3);
    }
    if !matches!(stage, BeforeName) && nonempty {
        emit!(4);
    }
    emit!(5);
    if last {
        emit!(6);
    }
    if !matches!(stage, ReadObserver) {
        emit!(7);
        emit!(8);
    }
    events[idx] = 9;
    events
}

use Stage::*;
const SITES: [(u32, Stage); 11] = [
    (0x2503539, BeforeName),
    (0x25035f5, NameOnly),
    (0x250365d, WithClone),
    (0x2503693, Identity),
    (0x25036aa, Identity),
    (0x2503765, WithClone),
    (0x250381b, Identity),
    (0x2503878, ReadObserver),
    (0x250395a, Identity),
    (0x2503969, WithClone),
    (0x2503983, NameOnly),
];

#[repr(C)]
pub struct Row {
    site: u32,
    cases: [[u8; 8]; 4],
}

#[unsafe(link_section = ".traces")]
#[used]
static TRACES: [Row; 11] = {
    let mut rows = [const { Row { site: 0, cases: [[0; 8]; 4] } }; 11];
    let mut i = 0;
    while i < SITES.len() {
        let (site, stage) = SITES[i];
        rows[i].site = site;
        let mut j = 0;
        while j < 4 {
            rows[i].cases[j] = cleanup(stage, j >= 2, j % 2 == 1);
            j += 1;
        }
        i += 1;
    }
    rows
};
