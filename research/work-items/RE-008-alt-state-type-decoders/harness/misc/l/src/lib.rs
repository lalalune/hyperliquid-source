#![allow(dead_code)]
//! Records that belong to no state family: bug alert settings, file snapshot requests, the signer action and
//! JSON-RPC error records.
use misc_base::Time;
use serde::Deserialize as De;
use std::hint::black_box;
use std::borrow::Cow;

/// When an alert at one code location was last acknowledged.
#[derive(De)]
pub struct BugAlertAck { pub code_location: String, pub last_seen_before: Time }
/// Alerts that contain all these texts are ignored until the time.
#[derive(De)]
pub struct Ignore { pub until: Time, pub required_matches: Vec<String> }

/// Other readers of the same field types.
#[derive(De)]
pub struct Texts { pub a: String, pub b: String, pub c: Vec<String>, pub d: Vec<String> }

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


/// More users of the drop of `io::Error`; #115 has copies of the JSON readers with and without its inlining.
pub trait DropsIoError {
    fn one<T>(&mut self, p: *mut std::io::Error);
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]);
}
/// Implemented for a serde_json type so that rustc places the functions in the codegen unit of the serde_json code.
type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
impl DropsIoError for Reader {
    #[inline(never)]
    fn one<T>(&mut self, p: *mut std::io::Error) { black_box(size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
    #[inline(never)]
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]) { black_box(size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
}
#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    #[cfg(feature = "io-drop-value")]
    black_box([<Reader as DropsIoError>::one::<u8> as *const (), <Reader as DropsIoError>::two::<u8> as *const ()]);
    #[cfg(feature = "io-drop-ref")]
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
    #[cfg(feature = "alerts")]
    {
        let _ = black_box(rmp_serde::from_slice::<BugAlertAck>(b));
        let _ = black_box(rmp_serde::from_slice::<Ignore>(b));
        let _ = black_box(rmp_serde::from_slice::<Texts>(b));
        let _ = black_box(rmp_serde::from_slice::<(u64, u64)>(b)); // reports lengths with another `Expected`
    }
    #[cfg(feature = "alerts-json")]
    {
        let s = std::str::from_utf8(b).unwrap_or("");
        let _ = black_box(serde_json::from_str::<BugAlertAck>(s));
        let _ = black_box(serde_json::from_str::<Ignore>(s));
        let _ = black_box(serde_json::from_str::<(u64, u64)>(s));
    }
    #[cfg(feature = "snapshot")]
    {
        let _ = black_box(serde_json::from_slice::<SnapshotHolder>(b));
    }
    #[cfg(feature = "rpc")]
    {
        let _ = black_box(serde_json::from_slice::<JsonRpcResponse>(b));
    }
    #[cfg(feature = "invalid")]
    {
        let _ = black_box(serde_json::from_slice::<InvalidRequest>(b));
        let _ = black_box(serde_json::from_str::<InvalidRequest>(std::str::from_utf8(b).unwrap_or("")));
    }
}
