//! Lazy default rows that readers of this crate reach directly.
use l1::{L1Map, margin::Account};
use std::{collections::VecDeque, hint::black_box, sync::LazyLock};

/// 0x64fda80, made by 0x44e9f40.
pub static ACCOUNT: LazyLock<Account> = LazyLock::new(|| Account { positions: L1Map::Small(VecDeque::new()), words: black_box([0; 11]) });

/// 0x64fda20: the address that the zero address and the reserved one stand for.
pub static NOBODY: LazyLock<l1::Address> = LazyLock::new(crate::random_address);
