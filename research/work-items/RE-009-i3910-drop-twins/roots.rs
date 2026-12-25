use records::*;
use std::{hint::black_box, ptr::drop_in_place};
fn main() {
    black_box(drop_in_place::<Table> as *const ());
    records::roots();
    black_box(anyhow::Error::new::<std::fmt::Error> as *const ());
    black_box(anyhow::Error::new::<std::num::TryFromIntError> as *const ());
    black_box(owners::release as *const ());
    black_box(owners::release_value as *const ());
    black_box(drop_in_place::<owners::Wide> as *const ());
    let n = black_box(2);
    black_box(hl_resid_btmap::build_map(
        &hl_resid_btmap::Ctx { base: n },
        "db",
        n > 1,
    ));
    black_box(hl_resid_btmap::ballast::run(n));
}
