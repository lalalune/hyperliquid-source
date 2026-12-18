
// Force a second name for the same serialized token pair. This is a build
// control only and does not add a variant to Action or SpotDeployAction.
use node115_alt_trading_action_serialize::{unvalidated::Unvalidated, vote_global::Token};
#[derive(Serialize)]
struct TokenPair((Unvalidated<Token>, Unvalidated<Token>));
#[derive(Serialize)]
enum ProbeVariant { Pair { tokens: TokenPair } }
#[derive(Serialize)]
#[serde(tag = "type")]
enum Probe { Example(ProbeVariant) }
fn probe(p: &Probe) {
    let _ = rmp_serde::to_vec_named(p);
    let _ = serde_json::to_vec_pretty(p);
}
