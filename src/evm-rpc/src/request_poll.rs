//! Request polls of the plain asynchronous RPC methods in node #115.
//! The shape is that of the public jsonrpsee server macro: named
//! parameters are read as one object, positional ones in declaration order.
use std::{future::Future, pin::Pin, sync::Arc};

pub type Served<T> = Pin<Box<dyn Future<Output = T>>>;

/// A handler result that can be encoded for one request.
pub trait Reply {
    type Id;
    type Payload;
    type Response: Response;
    fn into_payload(self) -> Self::Payload;
    fn encode(id: Self::Id, payload: Self::Payload, limit: usize) -> Self::Response;
}

pub trait Response {
    type Extensions: Clone;
    fn with_extensions(self, extensions: Self::Extensions) -> Self;
}

/// The handler sees a copy of the extensions. The original is attached to the
/// response after encoding.
pub fn serve<R, P, S, E, F, C>(
    params: P,
    id: R::Id,
    server: Arc<S>,
    extensions: E,
    limit: usize,
    callback: C,
) -> Served<R::Response>
where
    P: 'static,
    S: 'static,
    E: Clone + 'static,
    R: Reply + 'static,
    R::Response: Response<Extensions = E>,
    F: Future<Output = R> + 'static,
    C: Fn(P, Arc<S>, E) -> F + Copy + 'static,
{
    Box::pin(async move {
        let payload = callback(params, server, extensions.clone())
            .await
            .into_payload();
        R::encode(id, payload, limit).with_extensions(extensions)
    })
}

/// Decode the declared arguments or return the payload for the first failure.
///
/// `ParamsObject` names the caller's record for object parameters. `rejected`
/// and `rejected_object` are called directly so that their cold attribute
/// reaches the failure branches.
#[macro_export]
macro_rules! decode_arguments {
    ($params:ident, $payload:ident, $rejected:path, $rejected_object:path, $($arg:ident: $ty:ident),+) => {
        // One argument is a parenthesised value here, not a one-element tuple.
        if $params.is_object() {
            let parsed: ParamsObject = match $params.parse() {
                Ok(parsed) => parsed,
                Err(error) => {
                    $rejected_object(&error);
                    return $payload::error(error);
                }
            };
            ($(parsed.$arg),+)
        } else {
            let mut sequence = $params.sequence();
            $(let $arg: $ty = match sequence.next() {
                Ok(value) => value,
                Err(error) => {
                    $rejected(stringify!($arg), stringify!($ty), &error, false);
                    return $payload::error(error);
                }
            };)+
            ($($arg),+)
        }
    };
}
