#![forbid(unsafe_code)]
mod clearinghouses;
mod perp_dex;

fn main() {
    std::hint::black_box((
        perp_dex::get as *const (),
        perp_dex::get_mut as *const (),
        clearinghouses::get as *const (),
        clearinghouses::get_mut as *const (),
    ));
}
