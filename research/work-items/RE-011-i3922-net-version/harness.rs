#![forbid(unsafe_code)]
use rpc::*;
use std::hint::black_box;
use std::sync::Arc;
const DIGITS: usize = if cfg!(short_buffer) { 19 } else { 20 };
type Call = Arc<dyn Fn(Id, Params, usize, Extensions) -> MethodResponse>;
fn netid(server: Arc<u8>) -> Call {
    Arc::new(move |id, params, limit, ext| {
        let value = (|s: &u8, _params: Params| {
            decimal(
                network(*s).id,
                &mut [std::mem::MaybeUninit::uninit(); DIGITS],
            )
            .to_owned()
        })(&server, params);
        let payload = Payload::success(value);
        MethodResponse::response(id, payload, limit).with_extensions(ext)
    })
}
pub fn entry() {
    let s = black_box(Arc::new(1));
    black_box(netid(s));
}
