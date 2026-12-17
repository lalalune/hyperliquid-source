//! Records that belong to no state family: bug alert settings, file snapshot requests, the signer action and
//! JSON-RPC error records.
use super::*;
use std::borrow::Cow;

/// When an alert at one code location was last acknowledged.
#[derive(De)]
pub struct BugAlertAck { pub code_location: String, pub last_seen_before: InnerTime }
/// Alerts that contain all these texts are ignored until the time.
#[derive(De)]
pub struct Ignore { pub until: InnerTime, pub required_matches: Vec<String> }

#[derive(De)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum FileSnapshotRequest {
    ReferrerStates,
    L4Snapshots { include_users: bool, include_trigger_orders: bool, #[serde(default)] coin: Option<Coin>, #[serde(default)] include_l4_details: bool },
}
#[derive(De)]
pub struct Coin(pub String);
/// A request that holds a snapshot request, as the info server's request does.
#[derive(De)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum SnapshotHolder { FileSnapshot { request: FileSnapshotRequest, out_path: String }, Other { coin: Coin } }

#[derive(De)]
#[serde(deny_unknown_fields)]
pub enum CSignerAction {
    #[serde(rename = "unjailSelf")] UnjailSelf,
    #[serde(rename = "jailSelf")] JailSelf,
    #[serde(rename = "voteJail")] VoteJail { signer: CSigner, jail_until: InnerTime },
}
/// The tagged enum the action is read from.
#[derive(De)]
#[serde(tag = "type")]
pub enum TaggedAction { #[serde(rename = "CSignerAction")] CSigner(CSignerAction), Signers { a: CSigner, b: InnerTime, c: CSigner, d: InnerTime } }

#[derive(De)]
pub struct JsonRpcError { pub code: i32, pub message: String, #[serde(default)] pub data: Option<serde_json::Value> }
#[derive(De)]
#[serde(untagged)]
pub enum JsonRpcResult { Result { result: serde_json::Value }, Error { error: JsonRpcError } }
#[derive(De)]
pub struct JsonRpcResponse { pub jsonrpc: String, pub id: u64, #[serde(flatten)] pub result: JsonRpcResult }

/// `jsonrpsee_types::params::Id` and `jsonrpsee_types::request::InvalidRequest` 0.26 (MIT).
#[derive(De)]
#[serde(deny_unknown_fields)]
#[serde(untagged)]
pub enum Id<'a> { Null, Number(u64), #[serde(borrow)] Str(Cow<'a, str>) }
#[derive(De)]
pub struct InvalidRequest<'a> { #[serde(borrow)] pub id: Id<'a> }

#[cfg(feature = "json")]
pub fn text(b: &[u8]) {
    use std::hint::black_box;
    let s = std::str::from_utf8(b).unwrap_or("");
    let _ = black_box(serde_json::from_str::<InvalidRequest>(s));
    let _ = black_box(serde_json::from_slice::<InvalidRequest>(b));
    let _ = black_box(serde_json::from_slice::<JsonRpcResponse>(b));
    use_it::<SnapshotHolder>(b);
    use_it::<FileSnapshotRequest>(b);
}
pub fn run(b: &[u8]) {
    use_it::<BugAlertAck>(b);
    use_it::<Ignore>(b);
    use_it::<TaggedAction>(b);
    #[cfg(feature = "json")]
    text(b);
}
