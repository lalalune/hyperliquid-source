use serde::Serialize;

/// The text of `P`. Which wrappers it has cannot be seen: a newtype adds no code.
#[derive(Serialize)]
pub struct UnvalidatedText(pub String);
