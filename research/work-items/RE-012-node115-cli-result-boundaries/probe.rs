//! Code-generation roots for RE-012. No root executes a command.
#![allow(dead_code)]
#[path = "../../../src/action-dispatch/src/dispatch.rs"]
mod dispatch;
use node_runtime::cli::{expect_action, expect_generated_wallet};

// The 134 opaque VoteGlobal tags give the 92-variant outer Action its
// 0x86..0xe1 tags. The result reader observes a 32-bit tag. The payload
// is opaque here. Only the independently recovered extent is used.
#[repr(u32)]
#[rustfmt::skip]
pub enum Vote {
    V0([u64; 29]),
    V1, V2, V3, V4, V5, V6, V7, V8, V9, V10,
    V11, V12, V13, V14, V15, V16, V17, V18, V19, V20,
    V21, V22, V23, V24, V25, V26, V27, V28, V29, V30,
    V31, V32, V33, V34, V35, V36, V37, V38, V39, V40,
    V41, V42, V43, V44, V45, V46, V47, V48, V49, V50,
    V51, V52, V53, V54, V55, V56, V57, V58, V59, V60,
    V61, V62, V63, V64, V65, V66, V67, V68, V69, V70,
    V71, V72, V73, V74, V75, V76, V77, V78, V79, V80,
    V81, V82, V83, V84, V85, V86, V87, V88, V89, V90,
    V91, V92, V93, V94, V95, V96, V97, V98, V99, V100,
    V101, V102, V103, V104, V105, V106, V107, V108, V109, V110,
    V111, V112, V113, V114, V115, V116, V117, V118, V119, V120,
    V121, V122, V123, V124, V125, V126, V127, V128, V129, V130,
    V131, V132, V133,
}

type Action = dispatch::Action<[u64; 29], Vote>;
type Decoded = Result<Action, serde_json::Error>;
type Opaque = [u64; 19];
type Generated = Result<Opaque, anyhow::Error>;
const _: () = {
    assert!(size_of::<Action>() == 0xf0);
    assert!(size_of::<Decoded>() == 0xf0);
    assert!(size_of::<Opaque>() == 0x98);
    assert!(size_of::<Generated>() == 0xa0);
};

#[unsafe(no_mangle)]
pub fn consume_action(input: Decoded) -> Action {
    expect_action(input)
}

#[unsafe(no_mangle)]
pub fn consume_generated(input: Generated) -> Opaque {
    expect_generated_wallet(input)
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Give the I/O error its own Debug table. The target also has a shared I/O
// destructor reached separately from the JSON error destructor.
#[unsafe(no_mangle)]
pub fn io_error(input: std::io::Error) -> Box<dyn std::fmt::Debug> {
    Box::new(input)
}
