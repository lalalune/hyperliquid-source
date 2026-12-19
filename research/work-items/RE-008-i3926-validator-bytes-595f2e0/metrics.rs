use base::*;
use std::sync::Arc;

// Layout model for the shared record, including the observed constants.
// The callback's type and the table key types are hypotheses.
#[inline(never)]
fn create(name: String) -> Arc<Root> {
    let a = Default::default();
    let b = Default::default();
    let pending = None;
    let c = Default::default();
    let d = Default::default();
    let core = Core {
        a: Wide(a, 10_000, 3_153_600, || false),
        b, name, pending, c, writer: None, d,
    };
    Arc::new(Root(0, 1, 0.2, core))
}

pub struct Metrics(pub Arc<Validators>, pub Arc<Root>, pub Arc<Root>);

#[inline(never)]
fn metrics(keys: Validators) -> Metrics {
    Metrics(
        Arc::new(keys),
        create("consensus_validator_tx_bytes".into()),
        create("consensus_validator_non_tx_bytes".into()),
    )
}

fn main() {
    black_box(metrics as fn(_) -> _);
    black_box(std::ptr::drop_in_place::<Option<Pending>> as *const ());
    black_box(base::release as fn(_, _));
}
