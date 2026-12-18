#![forbid(unsafe_code)]
use rpc::*;
use std::hint::black_box;
use std::sync::Arc;
type Call = Arc<dyn Fn(Id, Params, usize, Extensions) -> MethodResponse>;
macro_rules! adapter {
    ($name:ident,$read:ident,$tag:expr) => {
        // Opaque read boundaries. Distinct test values prevent folding the three methods.
        #[inline(never)]
        fn $read(server: &support::Server) -> Result<u64, Failure> {
            if black_box(false) {
                panic!()
            }
            black_box(server);
            black_box(Ok($tag))
        }
        fn $name(server: Arc<support::Server>) -> Call {
            Arc::new(move |id, params, limit, ext| {
                let payload = ((|s: &support::Server, params: Params| {
                    let fields = convert_reply($read(s));
                    drop(params);
                    fields
                })(&server, params))
                .reply();
                MethodResponse::quantity(id, payload, limit).with_extensions(ext)
            })
        }
    };
}
adapter!(price, read_price, 1);
adapter!(bigprice, read_bigprice, 2);
adapter!(height, read_height, 3);
pub fn entry() {
    let s = black_box(Arc::new(support::Server(String::new())));
    black_box(price(s.clone()));
    black_box(bigprice(s.clone()));
    black_box(height(s));
}
