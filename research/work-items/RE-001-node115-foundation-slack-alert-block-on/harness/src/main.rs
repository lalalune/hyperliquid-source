#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as bb;
fn main() {
    hl_hf_probe::pads::all(up::RT.handle());
    hl_hf_probe::slack_alert::other_users();
    hl_hf_probe::slack_alert::send(bb(String::new()), bb(String::new()));
    let (h, t) = hl_hf_probe::other_connector();
    bb(hl_hf_probe::other_client(hyper_tls::HttpsConnector::from((h, t.unwrap().into()))));
    bb(hl_hf_probe::HttpClient::new(bb(true)));
}
