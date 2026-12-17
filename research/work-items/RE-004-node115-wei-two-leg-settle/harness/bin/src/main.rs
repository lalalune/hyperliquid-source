fn main() {
    let e: &hl_ws_l1::wr::Eng = std::hint::black_box(None).unwrap();
    hl_ws_l1::wr::anchor_wr(e);
}
