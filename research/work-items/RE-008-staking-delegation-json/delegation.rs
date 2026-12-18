// Field order on the wire is independent of memory order.
#[derive(Ser, PartialEq)]
pub struct UserDelegation {
    #[serde(rename = "t")]
    pub locked_until: Time,
    #[serde(rename = "w")]
    pub amount: u64,
}

// Give the integer formatter and vector growth path additional uses.
fn number_writers() {
    all::<Vec<u64>>();
    std::hint::black_box(serde_json::to_vec::<Vec<usize>> as *const ());
    std::hint::black_box(append as *const ());
}

fn append(v: &mut Vec<u64>, items: &[u64]) {
    v.reserve(items.len());
    v.extend_from_slice(items);
}
