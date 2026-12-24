use hyperc::{Body, Client, Request};
use hyper_tls::HttpsConnector;
type C = Client<HttpsConnector<hyperc::client::HttpConnector>, Body>;
pub async fn post(uri: String, body: Vec<u8>) -> anyhow::Result<Vec<u8>> {
    let c: C = Client::builder().build(HttpsConnector::new());
    let req = Request::post(uri).header("Content-Type", "application/json").body(Body::from(body))?;
    let r = c.request(req).await?;
    Ok(hyperc::body::to_bytes(r.into_body()).await?.to_vec())
}
pub async fn fetch(uri: String) -> anyhow::Result<Vec<u8>> {
    let c: C = Client::builder().build(HttpsConnector::new());
    let r = c.get(uri.parse()?).await?;
    Ok(hyperc::body::to_bytes(r.into_body()).await?.to_vec())
}
