//! Driver: keeps the handlers and the harness-only extra callers reachable. Never run.
mod alloc_shim;
use i3925cv::Users;
use std::hint::black_box;

macro_rules! keep {
    ($c:ident) => {
        black_box($c::a::State::vary as usize);
        $c::bulk::all();
        black_box($c::a::State::other as usize);
        black_box($c::a::State::create_vault as usize);
    };
}

fn main() {
    black_box(Users::other as usize);
    keep!(i3925cv);
    keep!(i3925cw);
}
