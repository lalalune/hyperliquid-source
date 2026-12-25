#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as bb;
async fn outer(t: &String, x: &String, c: &hl_hf_probe::HttpClient) -> anyhow::Result<()> {
    let tt = t;
    hl_hf_probe::slack_alert::post(&tt, x, c).await?;
    if bb(true) { hl_hf_probe::slack_alert::post(&tt, x, c).await?; }
    Ok(())
}
fn main() {
    bb(hl_hf_probe::slack_alert::other_err_a(bb("q")));
    bb(hl_hf_probe::slack_alert::other_err_b(bb(3), bb("q")));
    bb(hl_hf_probe::slack_alert::other_err_c(&bb(String::new())));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let c = hl_hf_probe::HttpClient::new(bb(true));
    let s = bb(String::new());
    bb(rt.block_on(outer(&s, &s, &c)).is_ok());
    let (h, t) = hl_hf_probe::other_connector();
    bb(hl_hf_probe::other_client(hyper_tls::HttpsConnector::from((h, t.unwrap().into()))));
    bb(hl_hf_probe::HttpClient::new(bb(true)));
}
