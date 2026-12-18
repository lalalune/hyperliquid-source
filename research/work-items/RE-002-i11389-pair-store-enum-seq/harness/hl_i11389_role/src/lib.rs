use serde::Serialize;

#[derive(Serialize, Clone, Copy)]
pub enum Role {
    #[serde(rename = "technical")]
    Technical,
    #[serde(rename = "treasury")]
    Treasury,
}
