use info_reply::InfoResponse;
use std::hint::black_box;

fn main() {
    if let Some(response) = black_box(None::<InfoResponse>) {
        let _ = black_box(response.reply());
    }
}
