//! Filler of a crate below the harness.
macro_rules! x8 {
    ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* };
}
/// Filler: a long body that compiles to nothing. Every codegen unit that calls it gets its own copy, so it adds weight to that
/// unit when rustc merges the smallest units.
#[inline]
pub fn weight<const N: u64>(x: u64) -> u64 {
    let mut x = x;
    x8! { x8! { x8! { x8! { x8! { x ^= N; } } } } }
    x
}
/// Consensus stand-ins: the payload of a timeout signature and its verifier, which the node calls in another crate.
pub struct Signature(pub [u64; 8], pub u8);
pub struct TimeoutPayload {
    pub context: [u64; 2],
    pub certificate_round: u64,
    pub vote_round: u64,
    pub signer: [u8; 20],
}
impl TimeoutPayload {
    #[inline]
    pub fn new(context: &[u64; 2], certificate_round: &u64, vote_round: u64, signer: &[u8; 20]) -> Self {
        Self { context: *context, certificate_round: *certificate_round, vote_round, signer: *signer }
    }
}
pub enum Payload<'a> {
    Block(&'a u64),
    Vote(&'a u64),
    Timeout(Box<TimeoutPayload>),
    Status(&'a u64),
    Peer(&'a u64),
}
#[inline(never)]
pub fn verify_payload(payload: &Payload<'_>, signer: &[u8; 20], signature: &Signature, stakes: &u64) -> bool {
    std::hint::black_box((payload, signer, signature, stakes));
    std::hint::black_box(true)
}
