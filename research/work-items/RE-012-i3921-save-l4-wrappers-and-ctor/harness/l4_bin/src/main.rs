#![forbid(unsafe_code)]

use std::sync::atomic::AtomicU64;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let ex = std::hint::black_box(info_api_i3921_l4_lib::Exchange {
        pad0: [0; 0x28],
        height: AtomicU64::new(42),
        pad1: [0; 0x970 - 0x30],
        perp_books: &[],
        pad2: [0; 0x14e0 - 0x980],
        spot_books: &[],
    });
    let spec = std::hint::black_box(Some(info_api_i3921_l4_lib::SnapshotSpec {
        coin: Some(String::from("BTC")),
        include_users: true,
        include_triggers: false,
        include_extra: true,
    }));
    info_api_i3921_l4_lib::save_l4_perp(spec, &ex, "out", std::hint::black_box(true));
    info_api_i3921_l4_lib::save_l4_spot(None, &ex, "out", std::hint::black_box(false));
    info_api_i3921_l4_lib::keep_generic_edges(&ex, "out");

    let handler = info_api_i3921_l4_lib::AbciStateInfoHandler {
        inner: Box::default(),
    };
    let fut = handler.bp_2978090(std::hint::black_box("ctx"));
    let _ = std::hint::black_box(fut);
}
