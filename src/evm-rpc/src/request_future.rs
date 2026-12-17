//! Request futures built by the asynchronous RPC callbacks of node #115.
//! Handlers borrow the server and, for most methods, a copy of the request
//! extensions, so both outlive the boxed handler future. Each reply is bound
//! before returning so that the request state is released after the handler.
#![allow(clippy::let_and_return)]
use std::{future::Future, pin::Pin, sync::Arc};

pub type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// A method whose decoded arguments own nothing.
pub trait PlainMethod {
    type Server;
    type Params;
    type Extensions;
    type Args: Copy;
    type Output;
    fn parse(params: &Self::Params) -> Result<Self::Args, Self::Output>;
    fn call<'a>(
        server: &'a Self::Server,
        args: Self::Args,
        extensions: &'a Self::Extensions,
    ) -> Boxed<'a, Self::Output>;
}

/// A method with one owned argument, as in eth_feeHistory and eth_getLogs.
pub trait OwnedMethod {
    type Server;
    type Params;
    type Extensions;
    type Arg;
    type Output;
    fn parse(params: &Self::Params) -> Result<(Self::Arg,), Self::Output>;
    fn call<'a>(
        server: &'a Self::Server,
        arg: Self::Arg,
        extensions: &'a Self::Extensions,
    ) -> Boxed<'a, Self::Output>;
}

/// eth_estimateGas: the transaction and state overrides are owned.
pub trait EstimateMethod {
    type Server;
    type Params;
    type Transaction;
    type State;
    type Output;
    #[allow(clippy::type_complexity)]
    fn parse(params: &Self::Params) -> Result<(Self::Transaction, Self::State), Self::Output>;
    fn call(
        server: &Self::Server,
        transaction: Self::Transaction,
        state: Self::State,
    ) -> Boxed<'_, Self::Output>;
}

/// eth_call: adds owned block overrides.
pub trait CallMethod {
    type Server;
    type Params;
    type Transaction;
    type State;
    type Block;
    type Output;
    #[allow(clippy::type_complexity)]
    fn parse(
        params: &Self::Params,
    ) -> Result<(Self::Transaction, Self::State, Self::Block), Self::Output>;
    fn call(
        server: &Self::Server,
        transaction: Self::Transaction,
        state: Self::State,
        block: Self::Block,
    ) -> Boxed<'_, Self::Output>;
}

/// A decoding failure answers immediately, without creating the handler.
pub fn plain<M: PlainMethod>(
    params: M::Params,
    server: Arc<M::Server>,
    extensions: M::Extensions,
) -> impl Future<Output = M::Output> {
    async move {
        let args = match M::parse(&params) {
            Ok(args) => args,
            Err(reply) => return reply,
        };
        let reply = M::call(&server, args, &extensions).await;
        reply
    }
}

pub fn owned<M: OwnedMethod>(
    params: M::Params,
    server: Arc<M::Server>,
    extensions: M::Extensions,
) -> impl Future<Output = M::Output> {
    async move {
        let (arg,) = match M::parse(&params) {
            Ok(args) => args,
            Err(reply) => return reply,
        };
        let reply = M::call(&server, arg, &extensions).await;
        reply
    }
}

/// The two simulation methods do not retain extensions while pending.
pub fn estimate<M: EstimateMethod>(
    params: M::Params,
    server: Arc<M::Server>,
) -> impl Future<Output = M::Output> {
    async move {
        let (transaction, state) = match M::parse(&params) {
            Ok(args) => args,
            Err(reply) => return reply,
        };
        let reply = M::call(&server, transaction, state).await;
        reply
    }
}

pub fn simulate<M: CallMethod>(
    params: M::Params,
    server: Arc<M::Server>,
) -> impl Future<Output = M::Output> {
    async move {
        let (transaction, state, block) = match M::parse(&params) {
            Ok(args) => args,
            Err(reply) => return reply,
        };
        let reply = M::call(&server, transaction, state, block).await;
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
