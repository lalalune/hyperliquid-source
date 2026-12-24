//! Kinds of margin, in a module of their own: the target loads these names after inlining at link time.
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MarginMode {
    Normal,
    NoCross,
    StrictIsolated,
}
