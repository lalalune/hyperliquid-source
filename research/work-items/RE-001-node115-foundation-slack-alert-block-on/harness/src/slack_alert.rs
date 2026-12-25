use anyhow::{anyhow, Result};
use hyper::{Body, Method, Request};
use serde_json::json;
use std::future::Future;
use std::time::Duration;
use hyper::{client::HttpConnector, Client};
use hyper_tls::HttpsConnector;

pub async fn sleep(secs: f64) {
    if secs != 0.0 {
        sleep_inner(secs).await
    }
    let _done = secs;
}
pub async fn sleep_inner(secs: f64) {
    tokio::time::sleep(Duration::from_secs_f64(secs)).await
}
pub async fn async_sleep_retry<T, F: Future<Output = Result<T>>>(
    name: &str,
    mut f: impl FnMut() -> F,
    delays: Vec<f64>,
) -> Result<T> {
    let mut last = match f().await {
        Ok(v) => return Ok(v),
        Err(e) => e,
    };
    for &d in &delays {
        sleep(d).await;
        match f().await {
            Ok(v) => return Ok(v),
            Err(e) => last = e,
        }
        let _slept = d;
    }
    Err(anyhow!(
        "{}",
        format_args!("async_sleep_retry retried {name} for sleep times {delays:?}\n last err {last}")
    ))
}

pub async fn slack_alert(channel: String, mut message: String) -> Result<()> {
    let Some(token) = &up::CONFIG.slack_token else { return Ok(()) };
    let _ = crate::build_mode::arguments();
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    let tls = native_tls::TlsConnector::new().unwrap();
    let mut https = HttpsConnector::from((http, tls.into()));
    https.https_only(false);
    let client: Client<_, Body> = Client::builder()
        .pool_idle_timeout(None)
        .retry_canceled_requests(false)
        .build(https);
    message.truncate(message.floor_char_boundary(2000));
    let text = format!("```{}```", message);
    let payload = json!({
        "channel": channel,
        "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text}}],
    });
    let body = serde_json::to_string(&payload).unwrap();
    async_sleep_retry(
        "slack alert",
        || async {
            let req = Request::builder()
                .method(Method::POST)
                .uri("https://slack.com/api/chat.postMessage")
                .header("Authorization", token)
                .header("content-type", "application/json")
                .body(Body::from(body.clone()))
                .unwrap();
            let _resp = crate::lu::timeout(client.request(req), 10.0, "slack alert request").await??;
            let _ = crate::build_mode::arguments();
            Ok(())
        },
        vec![1.0, 2.0, 4.0, 8.0],
    )
    .await
}

pub fn job(channel: String, message: String) -> impl Future<Output = ()> + Send {
    async move {
        if up::CHAIN.chain != up::LOCAL {
            slack_alert(channel, message).await.unwrap();
        }
    }
}

pub fn send(channel: String, message: String) {
    std::thread::spawn(move || crate::lu::block_on(false, job(channel, message)));
}

/// Stand-ins for the other code of the node's compilation unit that contains 0x15a0890: more users of anyhow's
/// `format_err` with other templates (node: 0x15a2030, 0x15a20a0, 0x15a3970) and of the request parts drop
/// (node: 0x15ab510 has six callers). Generic, so that rustc puts them in the unit of the coroutine bodies.
#[inline(never)]
pub fn other_err_a<T: Send>(e: anyhow::Error, t: T) -> (anyhow::Error, T) { (anyhow!("slack a: {e}"), t) }
#[inline(never)]
pub fn other_err_b(e: anyhow::Error) -> anyhow::Error { anyhow!("slack b: {e}") }
#[inline(never)]
pub fn other_err_c<T: Send>(name: &str, r: Result<T>) -> Result<T> { r.map_err(|e| anyhow!("slack c {name}: {e}")) }
#[inline(never)]
pub fn other_parts<T: Send>(p: http::request::Parts, t: T) -> T { drop(p); t }
#[inline(never)]
pub fn other_request<T: Send>(q: Option<http::Request<Body>>, t: T) -> T { drop(q); t }
#[inline(never)]
pub fn other_users() -> bool {
    use std::hint::black_box as bb;
    let q = || Request::new(Body::empty());
    let e = bb(other_err_a(anyhow::Error::msg(bb("q")), bb(1u32)));
    let r = bb(Err::<u64, _>(other_err_b(e.0)));
    let _ = bb(other_err_c(bb("n"), r));
    bb(other_parts(q().into_parts().0, bb(1u32)));
    bb(other_parts(q().into_parts().0, bb(1u64)));
    bb(other_request(bb(Some(q())), bb(1u32)));
    bb(true)
}
