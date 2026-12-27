#![forbid(unsafe_code)]

#[global_allocator]
static GLOBAL: jem::Jem = jem::Jem;

fn main() {
    hl_re004_side_l1::anchor_all();
}
