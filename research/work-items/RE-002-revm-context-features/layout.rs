//! Record rustc's offsets in data sections. No code is executed.
#![crate_type = "lib"]
use revm::{context::{CfgEnv, Journal}, database::EmptyDB, handler::MainnetContext};
use std::mem::{offset_of, size_of};

macro_rules! context_offsets {
    ($name:ident, $db:ty) => {
        #[no_mangle]
        pub static $name: [usize; 12] = {
            type C = MainnetContext<$db>;
            [
                size_of::<C>(),
                offset_of!(C, cfg),
                offset_of!(C, cfg.spec),
                offset_of!(C, journaled_state.inner),
                offset_of!(C, journaled_state.inner.depth),
                offset_of!(C, journaled_state.inner.cfg.spec),
                offset_of!(C, journaled_state.database),
                offset_of!(C, local.precompile_error_message),
                offset_of!(C, local.shared_memory_buffer),
                offset_of!(C, error),
                size_of::<Journal<$db>>(),
                size_of::<CfgEnv>(),
            ]
        };
    };
}
context_offsets!(BY_VALUE, EmptyDB);
context_offsets!(BORROWED, &'static mut EmptyDB);
