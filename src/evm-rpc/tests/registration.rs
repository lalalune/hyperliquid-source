use evm_rpc::{
    registration::{build, callback, Module, Registry},
    EVM_RPC_CORE_METHODS,
};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

struct Trace(Vec<(&'static str, usize, bool)>);
impl Registry for Trace {
    type Server = ();
    type Error = String;
    type Callback = (usize, bool, Arc<()>);

    fn initialize(server: ()) -> Module<Self> {
        Module {
            server: Arc::new(server),
            table: Trace(vec![]),
        }
    }
    fn callback<const I: usize, const ASYNC: bool>(server: Arc<()>) -> Self::Callback {
        (I, ASYNC, server)
    }
    fn insert(
        &mut self,
        name: &'static str,
        (i, tag, server): Self::Callback,
    ) -> Result<(), String> {
        assert_eq!(Arc::strong_count(&server), 2);
        self.0.push((name, i, tag));
        if matches!(i, 0 | 13 | 25) {
            Err(name.to_owned())
        } else {
            Ok(())
        }
    }
}

#[test]
fn all_26_registrations_survive_insertion_errors() {
    let module = build::<Trace>(());
    // Descriptor tags read from the stores at registration FDE + 0x74.
    let tags = b"01011001111101011101000110";
    assert_eq!(module.table.0.len(), tags.len());
    for (index, row) in module.table.0.iter().enumerate() {
        assert_eq!(
            *row,
            (EVM_RPC_CORE_METHODS[index], index, tags[index] == b'1')
        );
    }
    assert_eq!(Arc::strong_count(&module.server), 1);
}

#[test]
fn independent_futures_hold_the_server_until_completion_or_cancellation() {
    let server = Arc::new(37);
    let handler = callback(
        server.clone(),
        |params, server, ext, id, limit| async move { (params, *server, ext, id, limit) },
    );
    let canceled = handler("", 0, u32::MAX, 0, None);
    let mut active = handler("id", 1, 0, usize::MAX, Some(99));
    assert_eq!(Arc::strong_count(&server), 4);
    drop(canceled);
    drop(handler);
    assert_eq!(Arc::strong_count(&server), 2);
    assert_eq!(
        active
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready((1, 37, Some(99), "id", usize::MAX))
    );
    assert_eq!(Arc::strong_count(&server), 1);
}
