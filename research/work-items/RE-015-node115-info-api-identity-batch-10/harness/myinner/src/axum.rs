//! Stand-in for axum 0.6's handler and extractor shapes.
use bytes::Bytes;
use http::request::Parts;
use http::{HeaderMap, Request, StatusCode};
use std::fmt;
use std::future::Future;
use std::hint::black_box;
use std::net::SocketAddr;
use std::pin::Pin;

pub type BoxFuture<'a, R> = Pin<Box<dyn Future<Output = R> + Send + 'a>>;

pub trait Frames: Send {
    fn size(&self) -> Option<Bytes>;
}
impl Frames for Option<Bytes> {
    fn size(&self) -> Option<Bytes> {
        self.clone()
    }
}
pub type BoxBody = Pin<Box<dyn Frames>>;
pub type Response = http::Response<BoxBody>;

/// Request body of 0x30 bytes.
pub struct Body {
    pub kind: BodyKind,
    pub extra: Option<Box<String>>,
}
pub enum BodyKind {
    Once(Option<Bytes>),
    Channel { data: std::sync::Arc<(u64, Bytes)>, trailers: std::sync::Arc<(u64, String)>, length: u64 },
    Wrapped(Pin<Box<dyn Frames>>),
}

pub trait IntoResponse {
    fn into_response(self) -> Response;
}
impl IntoResponse for Response {
    #[inline]
    fn into_response(self) -> Response {
        self.map(|body| body)
    }
}
impl IntoResponse for std::convert::Infallible {
    #[inline]
    fn into_response(self) -> Response {
        match self {}
    }
}

pub trait FromRequestParts<S>: Sized {
    type Rejection: IntoResponse;
    fn from_request_parts<'a>(parts: &'a mut Parts, state: &'a S) -> BoxFuture<'a, Result<Self, Self::Rejection>>;
}
pub trait FromRequest<S, M>: Sized {
    type Rejection: IntoResponse;
    fn from_request<'a>(request: Request<Body>, state: &'a S) -> BoxFuture<'a, Result<Self, Self::Rejection>>
    where
        Self: 'a;
}

pub struct ConnectInfo<T>(pub T);
pub struct Json<T>(pub T);

/// Missing request extension.
pub struct ExtensionRejection(Box<dyn std::error::Error + Send + Sync>);
impl IntoResponse for ExtensionRejection {
    fn into_response(self) -> Response {
        text(StatusCode::INTERNAL_SERVER_ERROR, self.0.to_string())
    }
}

pub enum JsonRejection {
    Data(Box<dyn std::error::Error + Send + Sync>),
    Syntax(Box<dyn std::error::Error + Send + Sync>),
    ContentType,
    Bytes(Box<dyn std::error::Error + Send + Sync>),
}
impl IntoResponse for JsonRejection {
    fn into_response(self) -> Response {
        match self {
            JsonRejection::Data(error) => text(StatusCode::UNPROCESSABLE_ENTITY, error.to_string()),
            JsonRejection::Syntax(error) => text(StatusCode::BAD_REQUEST, error.to_string()),
            JsonRejection::ContentType => text(StatusCode::UNSUPPORTED_MEDIA_TYPE, String::from("type")),
            JsonRejection::Bytes(error) => text(StatusCode::PAYLOAD_TOO_LARGE, error.to_string()),
        }
    }
}

#[inline(never)]
pub fn text(status: StatusCode, text: String) -> Response {
    let mut response = Response::new(Box::pin(Some(Bytes::from(text))));
    *response.status_mut() = status;
    response
}

#[inline(never)]
pub fn bytes(status: StatusCode, bytes: Bytes) -> Response {
    let mut response = Response::new(Box::pin(Some(bytes)));
    *response.status_mut() = status;
    response
}

#[derive(Debug)]
struct Missing;
impl fmt::Display for Missing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("missing")
    }
}
impl std::error::Error for Missing {}

fn extension<'a, T: Clone + Send + Sync + 'static>(parts: &'a mut Parts) -> BoxFuture<'a, Result<T, ExtensionRejection>> {
    Box::pin(async move { parts.extensions.get::<T>().cloned().ok_or_else(|| ExtensionRejection(Box::new(Missing))) })
}

impl<S: Send + Sync> FromRequestParts<S> for ConnectInfo<SocketAddr> {
    type Rejection = ExtensionRejection;
    fn from_request_parts<'a>(parts: &'a mut Parts, state: &'a S) -> BoxFuture<'a, Result<Self, ExtensionRejection>> {
        Box::pin(async move {
            let _ = &parts;
            let _state = state;
            match extension::<SocketAddr>(parts).await {
                Ok(address) => Ok(ConnectInfo(address)),
                Err(rejection) => match parts.extensions.get::<ConnectInfo<SocketAddr>>() {
                    Some(info) => Ok(ConnectInfo(info.0)),
                    None => Err(rejection),
                },
            }
        })
    }
}

impl<S> FromRequestParts<S> for HeaderMap {
    type Rejection = std::convert::Infallible;
    fn from_request_parts<'a>(parts: &'a mut Parts, _state: &'a S) -> BoxFuture<'a, Result<Self, Self::Rejection>> {
        Box::pin(async move { Ok(parts.headers.clone()) })
    }
}

impl<S: Send + Sync, T: Decode + Send> FromRequest<S, ()> for Json<T> {
    type Rejection = JsonRejection;
    fn from_request<'a>(request: Request<Body>, state: &'a S) -> BoxFuture<'a, Result<Self, JsonRejection>>
    where
        Self: 'a,
    {
        Box::pin(async move {
            if black_box(request.headers().is_empty()) {
                return Err(JsonRejection::ContentType);
            }
            match collect(request, state).await {
                Ok(bytes) => T::decode(&bytes).map(Json),
                Err(error) => Err(JsonRejection::Bytes(Box::new(error))),
            }
        })
    }
}

pub trait Decode: Sized {
    fn decode(bytes: &[u8]) -> Result<Self, JsonRejection>;
}

fn collect<'a, S: Sync>(request: Request<Body>, state: &'a S) -> BoxFuture<'a, Result<Bytes, std::io::Error>> {
    Box::pin(async move {
        black_box(state);
        match request.into_body().kind {
            BodyKind::Once(data) => Ok(data.unwrap_or_default()),
            BodyKind::Channel { data, trailers, length } => Ok(data.1.slice(..(length + trailers.0) as usize)),
            BodyKind::Wrapped(frames) => frames.size().ok_or_else(|| std::io::Error::other("body")),
        }
    })
}

pub trait Handler<M, S>: Clone + Send + Sized + 'static {
    type Future: Future<Output = Response> + Send + 'static;
    fn call(self, request: Request<Body>, state: S) -> Self::Future;
}

impl<F, Fut, S, Res, M, T1, T2, T3> Handler<(M, T1, T2, T3), S> for F
where
    F: FnOnce(T1, T2, T3) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Res> + Send,
    S: Send + Sync + 'static,
    Res: IntoResponse,
    T1: FromRequestParts<S> + Send,
    T2: FromRequestParts<S> + Send,
    T3: FromRequest<S, M> + Send,
{
    type Future = Pin<Box<dyn Future<Output = Response> + Send>>;

    fn call(self, request: Request<Body>, state: S) -> Self::Future {
        Box::pin(async move {
            let (mut parts, body) = request.into_parts();
            let state = &state;
            let first = match T1::from_request_parts(&mut parts, state).await {
                Ok(value) => value,
                Err(rejection) => return rejection.into_response(),
            };
            let second = match T2::from_request_parts(&mut parts, state).await {
                Ok(value) => value,
                Err(rejection) => return rejection.into_response(),
            };
            let request = Request::from_parts(parts, body);
            let third = match T3::from_request(request, state).await {
                Ok(value) => value,
                Err(rejection) => return rejection.into_response(),
            };
            let response = self(first, second, third).await;
            response.into_response()
        })
    }
}
