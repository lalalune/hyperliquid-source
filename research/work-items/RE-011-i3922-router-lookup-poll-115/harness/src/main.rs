//! Independent reconstruction of the #115 router's single-request lookup future.
use http::Extensions;
use jsonrpsee_core::server::{ConnectionId, MethodCallback, MethodResponse, Methods};
use jsonrpsee_types::{ErrorCode, ErrorObject, Id, InvalidRequest, Request};
use serde::de::IgnoredAny;
use std::future::Future;
use std::hint::black_box;
use std::net::IpAddr;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const LIMIT: usize = 1 << 20;

#[allow(dead_code)]
struct Outcome<'a> {
    method: Option<&'static str>,
    raw: &'a str,
    reply: MethodResponse,
}

#[inline(never)]
async fn dispatch<'a>(methods: &Methods, input: &'a str, ip: IpAddr) -> Outcome<'a> {
    if serde_json::from_str::<IgnoredAny>(input).is_err() {
        return Outcome {
            reply: MethodResponse::error(Id::Null, ErrorObject::from(ErrorCode::ParseError)),
            raw: input,
            method: None,
        };
    }
    if let Ok(request) = serde_json::from_str::<Request<'_>>(input) {
        let id = request.id.clone();
        let params = jsonrpsee_types::Params::new(request.params.as_ref().map(|v| v.get()));
        let mut extensions = Extensions::new();
        extensions.insert(ip);
        if let Some((name, callback)) = methods.method_with_name(request.method_name()) {
            return Outcome {
                method: Some(name),
                raw: input,
                reply: match callback {
                    MethodCallback::Sync(call) => call(id, params, LIMIT, extensions),
                    MethodCallback::Async(call) => {
                        call(
                            id.into_owned(),
                            params.into_owned(),
                            ConnectionId(0),
                            LIMIT,
                            extensions,
                        )
                        .await
                    }
                    _ => MethodResponse::error(
                        request.id,
                        ErrorObject::from(ErrorCode::MethodNotFound),
                    ),
                },
            };
        }
        return Outcome {
            reply: MethodResponse::error(request.id, ErrorObject::from(ErrorCode::MethodNotFound)),
            raw: input,
            method: None,
        };
    }
    let id = match serde_json::from_str::<InvalidRequest<'_>>(input) {
        Ok(req) => req.id,
        Err(_) => Id::Null,
    };
    Outcome {
        reply: MethodResponse::error(id, ErrorObject::from(ErrorCode::InvalidRequest)),
        raw: input,
        method: None,
    }
}

// Keep two distinct direct poll sites. This driver models only call nesting.
async fn route<'a>(methods: &Methods, input: &'a str, ip: IpAddr) -> Vec<Outcome<'a>> {
    if input.starts_with('[') {
        let values: Vec<&serde_json::value::RawValue> =
            serde_json::from_str(input).unwrap_or_default();
        let mut out = Vec::new();
        for call in values {
            out.push(dispatch(methods, call.get(), ip).await);
        }
        out
    } else {
        vec![dispatch(methods, input, ip).await]
    }
}

fn keep<F: Future>(_: F) {
    black_box(F::poll as fn(_, _) -> _);
    black_box(std::ptr::drop_in_place::<F> as unsafe fn(_));
}

fn main() {
    // Keep cleanup and extension insertion instances available to LLVM.
    black_box(std::ptr::drop_in_place::<std::borrow::Cow<'_, str>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
    keep(route(
        &Methods::new(),
        "",
        std::net::Ipv4Addr::LOCALHOST.into(),
    ));
    black_box(Extensions::insert::<IpAddr> as fn(&mut Extensions, IpAddr) -> Option<IpAddr>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonrpsee_core::server::ResponsePayload;
    use serde_json::{json, Value};
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        pin::pin,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        task::{Context, Poll, Waker},
    };

    fn ready<T>(future: impl Future<Output = T>) -> T {
        match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("unexpected suspension"),
        }
    }

    fn reply(out: &Outcome<'_>) -> Value {
        serde_json::from_str(out.reply.to_json().get()).unwrap()
    }

    #[test]
    fn errors_preserve_available_ids() {
        let methods = Methods::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for (input, id, code) in [
            ("{", Value::Null, -32700),
            (r#"{"id":4}x"#, Value::Null, -32700),
            (r#"{"jsonrpc":"2.0","method":"a"}"#, Value::Null, -32600),
            (
                r#"{"id":"request","method":false}"#,
                json!("request"),
                -32600,
            ),
            (
                r#"{"jsonrpc":"2.0","method":"absent","id":27}"#,
                json!(27),
                -32601,
            ),
        ] {
            let out = ready(dispatch(&methods, input, ip));
            assert_eq!(out.raw, input);
            assert_eq!(out.method, None);
            let value = reply(&out);
            assert_eq!(value["id"], id);
            assert_eq!(value["error"]["code"], code);
        }
    }

    #[test]
    fn sync_dispatch_and_unsupported_callback() {
        let mut methods = Methods::new();
        let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
        methods
            .verify_and_insert(
                "echo",
                MethodCallback::Sync(Arc::new(move |id, params, limit, ex| {
                    assert_eq!(limit, 0x100000);
                    assert_eq!(ex.get::<IpAddr>(), Some(&ip));
                    let [x] = params.parse::<[u8; 1]>().unwrap();
                    MethodResponse::response(id, ResponsePayload::success(x), limit)
                })),
            )
            .unwrap();
        methods
            .verify_and_insert(
                "unused",
                MethodCallback::Unsubscription(Arc::new(|_, _, _, _, _| {
                    panic!("unsupported callback executed")
                })),
            )
            .unwrap();
        let input = r#"[{"jsonrpc":"2.0","method":"echo","id":"\u0061","params":[7]},{"jsonrpc":"2.0","method":"unused","id":9}]"#;
        let out = ready(route(&methods, input, ip));
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].method, Some("echo"));
        assert_eq!(reply(&out[0]), json!({"jsonrpc":"2.0","id":"a","result":7}));
        assert_eq!(out[1].method, Some("unused"));
        assert_eq!(reply(&out[1])["error"]["code"], -32601);
        assert_eq!(reply(&out[1])["id"], 9);
    }

    #[test]
    fn async_suspend_resume_and_cancel() {
        struct Ticket(Arc<AtomicUsize>);
        impl Drop for Ticket {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let mut methods = Methods::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let count = Arc::new(AtomicUsize::new(0));
        let issued = count.clone();
        methods
            .verify_and_insert(
                "async",
                MethodCallback::Async(Arc::new(move |id, params, connection, limit, ex| {
                    assert_eq!(connection, ConnectionId(0));
                    assert_eq!(limit, 0x100000);
                    assert_eq!(ex.get::<IpAddr>(), Some(&ip));
                    let ticket = Ticket(issued.clone());
                    let mut seen = false;
                    Box::pin(std::future::poll_fn(move |cx| {
                        let _guard = &ticket;
                        if !seen {
                            seen = true;
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        let [x] = params.parse::<[u8; 1]>().unwrap();
                        Poll::Ready(MethodResponse::response(
                            id.clone(),
                            ResponsePayload::success(x),
                            limit,
                        ))
                    }))
                })),
            )
            .unwrap();
        let input = r#"{"jsonrpc":"2.0","method":"async","id":"a","params":[9]}"#;
        let mut cx = Context::from_waker(Waker::noop());
        {
            let mut pending = pin!(dispatch(&methods, input, ip));
            assert!(pending.as_mut().poll(&mut cx).is_pending());
            assert_eq!(count.load(Ordering::Relaxed), 0);
        }
        assert_eq!(count.load(Ordering::Relaxed), 1);
        let mut resumed = pin!(dispatch(&methods, input, ip));
        assert!(resumed.as_mut().poll(&mut cx).is_pending());
        let Poll::Ready(out) = resumed.as_mut().poll(&mut cx) else {
            panic!("pending on second poll")
        };
        assert_eq!(out.raw, input);
        assert_eq!(out.method, Some("async"));
        assert_eq!(reply(&out), json!({"jsonrpc":"2.0","id":"a","result":9}));
        assert_eq!(count.load(Ordering::Relaxed), 2);
    }
}
