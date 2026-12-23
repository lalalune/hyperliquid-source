// SPDX-License-Identifier: MIT
use serde::Serialize;

macro_rules! tagged {
    ($name:ident, $key:literal, $content:literal, $export:ident, $($variant:tt)*) => {
        #[derive(Serialize)]
        #[serde(tag = $key, content = $content, rename_all = "camelCase")]
        pub enum $name { $($variant)* }

        #[no_mangle]
        pub fn $export(value: &$name) -> serde_json::Result<Vec<u8>> {
            serde_json::to_vec(value)
        }
    };
}

// Payloads only force emission of the adjacent tags.
tagged!(VaultRelationship, "type", "data", relationship, Normal, Child, Parent(u64));
tagged!(FAssetPosition, "type", "position", position, OneWay(u64));
tagged!(UserRole, "role", "data", role, Missing, User, Agent(u64), Vault, SubAccount(u64));
