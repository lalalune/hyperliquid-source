#![forbid(unsafe_code)]
//! Accessors kept in a separate crate from the generic route constructor.
//!
//! They are opaque calls before ThinLTO. That lets LLVM keep the route's
//! optional-tree tag and its kind argument in registers; inlining the acquire
//! loads of the lazy cells any earlier forces both to be reloaded from memory.

use global_constants::{AwsName::*, STATIC_CONFIG};
use node115_db::db_hub::DbKind;
use std::sync::LazyLock;

static BUILD_MODE: LazyLock<String> =
    LazyLock::new(|| dir_lifetime::build_mode::build_mode(std::env::args()));

/// Forces the cell at 0x64f01c0. The router never reads the value.
pub fn force_build_mode() {
    let _ = &*BUILD_MODE;
}

/// Configuration bytes 10, 19..=26 and 32 at StaticConfig + 0x48.
pub fn writers_disabled() -> bool {
    matches!(
        STATIC_CONFIG.aws_name,
        Ea2 | SoloTestnet
            | SoloMainnet
            | LockerTestnet
            | LockerMainnet
            | RpcTestnet
            | RpcSandbox
            | RpcMainnet
            | RpcMainnet2
            | SoloSandbox
    )
}

pub fn prefix(kind: DbKind) -> Vec<u8> {
    kind.prefix_bytes().to_vec()
}
