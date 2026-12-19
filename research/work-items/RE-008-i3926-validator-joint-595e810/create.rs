use base::*;
use std::sync::Arc;

// Layout model for the shared record, including the observed constants.
// The callback's type and the table key types are hypotheses.
#[inline(never)]
fn create(name: String) -> Arc<Root> {
    let a = std::collections::HashMap::with_hasher(state());
    let b = std::collections::HashMap::with_hasher(state());
    let name = name;
    let pending = None;
    let c = std::collections::HashMap::with_hasher(state());
    let d = std::collections::HashMap::with_hasher(state());
    Arc::new(Root {
        header: Header(0, Mode::On, 0.2),
        a,
        params: Params(
            std::num::NonZeroUsize::new(10_000).unwrap(),
            3_153_600,
            || false,
        ),
        b,
        name,
        pending,
        c,
        writer: None,
        d,
    })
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
    black_box(std::ptr::drop_in_place::<node115_base::daily_liner::DailyLiner> as *const ());
    black_box(metrics as fn(_) -> _);
    black_box(std::ptr::drop_in_place::<Option<Pending>> as *const ());
    black_box(base::release as fn(_, _));
}
