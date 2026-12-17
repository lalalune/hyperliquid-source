//! Model the final conversion after the request future completes.
use http::{HeaderMap, StatusCode};
use myinner::{Raw, axum::Response};
use serde_json::Value;

pub enum Body {
    Raw(Raw),
    Json { value: Value, headers: HeaderMap },
}

pub type Reply = Option<Body>;

// Only the interface is known. The raw converter consumes its own status.
#[cfg(not(test))]
unsafe extern "Rust" {
    #[cfg(not(wrong_converter))]
    safe fn raw_response(raw: Raw) -> Response;
    #[cfg(wrong_converter)]
    safe fn text_response(raw: Raw) -> Response;
}

#[cfg(wrong_converter)]
use text_response as raw_response;

#[inline(never)]
fn json(value: Value) -> Response {
    let mut response = myinner::axum::text(StatusCode::OK, value.to_string());
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

mod error {
    use super::*;
    #[inline(never)]
    pub fn empty(value: Option<()>) -> Response {
        let mut response =
            myinner::axum::text(StatusCode::OK, serde_json::to_string(&value).unwrap());
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        response
    }
}

pub fn respond(reply: Reply, status: StatusCode) -> Response {
    match reply {
        Some(Body::Raw(raw)) => raw_response(raw),
        None => {
            let mut response = error::empty(None);
            *response.status_mut() = status;
            response
        }
        Some(Body::Json { value, headers }) => {
            let mut response = json(value);
            *response.status_mut() = status;
            response.headers_mut().extend(headers);
            response
        }
    }
}

// Exercise the boundary with a local sink, without linking any target code.
#[cfg(test)]
fn raw_response((_, bytes, status): Raw) -> Response {
    myinner::axum::bytes(status, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::CONTENT_TYPE;

    #[test]
    fn raw_status_wins() {
        let raw = (HeaderMap::new(), "raw".into(), StatusCode::CREATED);
        let result = respond(Some(Body::Raw(raw)), StatusCode::BAD_REQUEST);
        assert_eq!(result.status(), StatusCode::CREATED);
        assert_eq!(result.body().size().unwrap(), "raw");
    }

    #[test]
    fn empty_uses_supplied_status() {
        let result = respond(None, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(result.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(result.body().size().unwrap(), "null");
        assert_eq!(result.headers()[CONTENT_TYPE], "application/json");
    }

    #[test]
    fn json_extends_after_serialization() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, "application/custom".parse().unwrap());
        headers.append("x-part", "one".parse().unwrap());
        headers.append("x-part", "two".parse().unwrap());
        let reply = Body::Json {
            value: Value::from(42),
            headers,
        };
        let result = respond(Some(reply), StatusCode::ACCEPTED);
        assert_eq!(result.status(), StatusCode::ACCEPTED);
        assert_eq!(result.body().size().unwrap(), "42");
        assert_eq!(result.headers()[CONTENT_TYPE], "application/custom");
        assert_eq!(result.headers().get_all("x-part").iter().count(), 2);
    }
}
