#![forbid(unsafe_code)]
mod clearinghouses;
mod perp_dex;

fn main() {
    std::hint::black_box((
        perp_dex::get as *const (),
        perp_dex::get_mut as *const (),
        clearinghouses::get as *const (),
        clearinghouses::get_mut as *const (),
        clearinghouses::by_asset as *const (),
        clearinghouses::by_asset_mut as *const (),
        clearinghouses::in_st as *const (),
        clearinghouses::in_st2 as *const (),
        perp_dex::asset_st as *const (),
        perp_dex::asset_st2 as *const (),
        clearinghouses::asset_st as *const (),
        clearinghouses::asset_st2 as *const (),
    ));
}
