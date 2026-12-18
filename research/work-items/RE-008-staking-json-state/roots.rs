#[derive(Ser)]
struct Snapshot { c_staking: CStaking }
#[derive(Ser)]
struct Shared {
    other: std::collections::BTreeSet<User>,
    flag: bool,
    clock: Time,
    token: Option<Wei>,
    value: Wei,
    elapsed: Duration,
}
pub fn run_all() {
    all::<(CStaking, CStaking, Vec<CStaking>)>();
    all::<(Shared, Shared)>();
    all::<(Snapshot, Snapshot)>();
    all::<EpochTracker<CValidatorStakes>>();
    all::<EpochTracker<std::collections::BTreeSet<CSigner>>>();
    all::<Delegations>();
    all::<PendingWithdrawals>();
    all::<AddressVotes>();
    all::<BucketGuard>();
}
pub fn all<T: Serialize>() {
    use std::hint::black_box;
    black_box((|x: &T| serde_json::to_vec_pretty(x)) as fn(&T) -> serde_json::Result<Vec<u8>>);
}
