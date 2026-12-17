//! Independently authored one-owned-argument request future model for #115.
use std::{future::Future, pin::Pin, sync::Arc};
pub type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;
pub trait ForwardMethod {
    type Server;
    type Params;
    type Arg;
    type Output;
    fn parse(params: &Self::Params) -> Result<(Self::Arg,), Self::Output>;
    fn call(server: &Self::Server, arg: Self::Arg) -> Boxed<'_, Self::Output>;
}
pub fn forward<M: ForwardMethod>(params: M::Params, server: Arc<M::Server>)
    -> impl Future<Output = M::Output> {
    async move {
        let (arg,) = match M::parse(&params) {
            Ok(args) => args,
            Err(reply) => return reply,
        };
        let reply = M::call(&server, arg).await;
        reply
    }
}

/// Run a handler on a copy of the extensions, then encode its reply with the
/// request id, response limit and the original extensions. Cancelling while
/// the handler is pending releases it first, then the extensions, then the id.
pub fn respond<P, Id, S, E, T, R, F>(
    params: P,
    id: Id,
    server: Arc<S>,
    extensions: E,
    limit: usize,
    start: impl FnOnce(P, Arc<S>, E) -> F,
    encode: impl FnOnce(Id, T, usize, E) -> R,
) -> impl Future<Output = R>
where
    E: Clone,
    F: Future<Output = T>,
{
    async move {
        let reply = start(params, server, extensions.clone()).await;
        encode(id, reply, limit, extensions)
    }
}
