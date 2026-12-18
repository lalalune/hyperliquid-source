// MIT. Appended to the Batch 10 model in place of its function-pointer entry.
// The unused connection argument's type is inferred only to one register.
type Callback = dyn Fn(Id, Params, u64, usize, Extensions) -> Served<MethodResponse>;

pub fn callback(server: Arc<Forwarder>) -> Arc<Callback> {
    Arc::new(move |id, params, _connection, limit, ext| {
        send_raw_tx::register(params, id, server.clone(), ext, limit)
    })
}

pub fn entry() {
    black_box(callback as fn(Arc<Forwarder>) -> _);
}
