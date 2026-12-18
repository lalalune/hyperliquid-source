// MIT. Only ownership at the two suspension points is under test.
use futures_util::future::select_ok;
async fn job(s: String, meta: [u64; 4]) {
    let handle = tokio::spawn(async move {
        black_box((s, meta));
    });
    let _ = handle.await;
}
async fn lookup(s: &str) {
    job(s.to_owned(), [1; 4]).await;
}
async fn race(service: &Service, context: [u64; 5]) {
    let text = black_box(String::new());
    let addrs = black_box(None::<Vec<Address>>);
    lookup(&text).await;
    // Opaque selection and fallback. Leave a conditional move across the
    // second suspension. The address source and branch predicates are unknown.
    if black_box(true) {
        black_box(addrs);
    }
    if black_box(false) {
        return;
    }
    let requests = produce(black_box(Vec::new()), 2, service, &context);
    if !requests.is_empty() {
        let _ = select_ok(requests).await;
    }
}
fn roots(s: &Service) {
    keep(race(s, [1; 5]));
    keep((race(s, [1; 5]), String::new()));
}
