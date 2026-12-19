#[derive(Serialize)]
pub struct Flag(pub bool);
#[derive(Serialize)]
pub struct Amounts {
    amount: Option<u64>,
    qty: Option<u64>,
    fee: Option<u64>,
    daily: Option<u64>,
    limit: Option<u64>,
    epoch: Option<u64>,
    l: Option<u64>,
    n: Option<u64>,
    q: Option<u64>,
    max: Option<u64>,
}
