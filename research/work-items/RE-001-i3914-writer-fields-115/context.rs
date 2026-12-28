#[derive(Debug, serde::Serialize)]
struct Round(u64);
#[derive(Debug, serde::Serialize)]
struct SystemNonce(u64);
#[derive(Debug, serde::Serialize)]
struct Time(chrono::NaiveDateTime);
#[derive(Debug, serde::Serialize)]
struct Hardfork {
    version: u64,
    round: Round,
}
#[derive(serde::Serialize)]
struct Context {
    hardfork_height: u64,
    hardfork: Hardfork,
    height: u64,
    tx_index: Option<u64>,
    round: Round,
    time: Time,
    prev_time: Time,
    next_oid: u64,
    next_lid: u64,
    next_twap_id: u64,
    system_nonce: SystemNonce,
    use_system_nonce: bool,
    mac: u64,
}
#[derive(serde::Serialize)]
struct VoteStatus {
    start: Round,
    end: Round,
    sealed: bool,
    pending: bool,
}
