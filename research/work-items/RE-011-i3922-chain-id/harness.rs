#![forbid(unsafe_code)]
use rpc::*;
use std::hint::black_box;
use std::sync::Arc;
type Call = Arc<dyn Fn(Id, Params, usize, Extensions) -> MethodResponse>;
fn chain(server: Arc<Server>) -> Call {
    Arc::new(move |id, params, limit, ext| {
        let value = (|s: &Server, _params: Params| network(s.network).id)(&server, params);
        let payload = Payload::success(value);
        MethodResponse::response(id, payload, limit).with_extensions(ext)
    })
}
pub fn entry() {
    let s = black_box(Arc::new(Server {
        opaque: [0; 125],
        network: 1,
    }));
    black_box(chain(s));
}
