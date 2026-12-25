use anyhow::Result;
use hyper::{Body, Method, Request};
use crate::HttpClient;

pub async fn post(token: &&String, text: &String, client: &HttpClient) -> Result<()> {
    let req = Request::builder()
        .method(Method::POST)
        .uri("https://slack.com/api/chat.postMessage")
        .header("Authorization", *token)
        .header("content-type", "application/json")
        .body(Body::from(text.clone()))
        .unwrap();
    let _resp = crate::lu::timeout(client.client.request(req), 10.0, "slack alert request").await??;
    let _ = crate::build_mode::arguments();
    Ok(())
}

#[inline(never)]
pub fn other_err_a(x: &str) -> anyhow::Error { anyhow::anyhow!("slack a {}", x) }
#[inline(never)]
pub fn other_err_b(x: u64, y: &str) -> anyhow::Error { anyhow::anyhow!("slack b {} {}", x, y) }
#[inline(never)]
pub fn other_err_c(x: &String) -> anyhow::Error { anyhow::anyhow!("slack c {:?}", x) }
