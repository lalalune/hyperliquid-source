// Minimal trait surface for measuring compiler locations, not node types.
extern crate self as axum;
extern crate self as http;
pub use async_trait::async_trait;
pub struct Request<B>(pub B);
pub mod request {
    pub struct Parts;
}
pub mod response {
    pub trait IntoResponse {}
    impl IntoResponse for () {}
}
pub mod extract {
    use super::*;
    #[async_trait]
    pub trait FromRequest<S, B>: Sized {
        type Rejection;
        async fn from_request(req: Request<B>, state: &S) -> Result<Self, Self::Rejection>;
    }
    #[async_trait]
    pub trait FromRequestParts<S>: Sized {
        type Rejection;
        async fn from_request_parts(
            parts: &mut request::Parts,
            state: &S,
        ) -> Result<Self, Self::Rejection>;
    }
}
mod with_rejection;
use extract::FromRequest;
pub struct Inner(pub u8);
#[async_trait]
impl FromRequest<(), u8> for Inner {
    type Rejection = ();
    async fn from_request(req: Request<u8>, _: &()) -> Result<Self, ()> {
        std::future::poll_fn(|cx| {
            cx.waker().wake_by_ref();
            std::task::Poll::Ready(Ok(Inner(req.0)))
        })
        .await
    }
}
pub fn probe(
    input: u8,
) -> impl std::future::Future<Output = Result<with_rejection::WithRejection<Inner, ()>, ()>> {
    with_rejection::WithRejection::from_request(Request(input), &())
}
