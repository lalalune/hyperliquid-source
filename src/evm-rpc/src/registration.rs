//! Core method registration at node #115 ELF VA 0x2a05f60.
//! Each method has a specialized callback. The router calls the shared
//! reference slot at +40, even for callbacks which construct a future.
use crate::method_router::EVM_RPC_CORE_METHODS;
use std::{future::Future, pin::Pin, sync::Arc};

/// The index is the position in EVM_RPC_CORE_METHODS. Descriptor tag 1
/// builds a future and tag 0 handles the call synchronously.
pub trait Registry: Sized {
    type Server;
    type Error;
    type Callback;
    fn callback<const I: usize, const ASYNC: bool>(server: Arc<Self::Server>) -> Self::Callback;
    fn insert(&mut self, name: &'static str, cb: Self::Callback) -> Result<(), Self::Error>;
    fn initialize(server: Self::Server) -> Module<Self>;
}

#[repr(C)]
pub struct Module<T: Registry> {
    pub server: Arc<T::Server>,
    pub table: T,
}
impl<T: Registry> Module<T> {
    #[inline(never)]
    pub(crate) fn register<const I: usize, const ASYNC: bool>(
        &mut self,
        name: &'static str,
    ) -> Result<(), T::Error> {
        let server = self.server.clone();
        self.table.insert(name, T::callback::<I, ASYNC>(server))
    }
}

/// The builder discards each insertion result, including owned errors.
/// An error on one method does not prevent subsequent registrations.
pub fn build<T: Registry>(server: T::Server) -> Module<T> {
    let mut module = T::initialize(server);
    macro_rules! register {
        ($index:literal, $is_async:literal) => {
            let _ = module.register::<$index, $is_async>(EVM_RPC_CORE_METHODS[$index]);
        };
    }
    register!(0, false);
    register!(1, true);
    register!(2, false);
    register!(3, true);
    register!(4, true);
    register!(5, false);
    register!(6, false);
    register!(7, true);
    register!(8, true);
    register!(9, true);
    register!(10, true);
    register!(11, true);
    register!(12, false);
    register!(13, true);
    register!(14, false);
    register!(15, true);
    register!(16, true);
    register!(17, true);
    register!(18, false);
    register!(19, true);
    register!(20, false);
    register!(21, false);
    register!(22, false);
    register!(23, true);
    register!(24, true);
    register!(25, false);
    module
}

pub type Reply<R> = Pin<Box<dyn Future<Output = R>>>;

/// Build a fresh request future from a shared registration. The third
/// argument (rcx) is unused. The last two arguments become the word at
/// frame +64 and the optional extension pointer at +56 respectively.
pub fn callback<S, Id, P, E, R, F, Fut>(
    server: Arc<S>,
    start: F,
) -> impl Fn(Id, P, u32, usize, E) -> Reply<R>
where
    F: Fn(P, Arc<S>, E, Id, usize) -> Fut,
    Fut: Future<Output = R> + 'static,
{
    move |id, p, _, limit, ext| Box::pin(start(p, server.clone(), ext, id, limit))
}
