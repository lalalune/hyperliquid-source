// SPDX-License-Identifier: MIT
#![no_std]
use core::fmt::{Result, Write};

// Model just the writer pair used by these five diagnostic methods.
pub trait Diagnostic: Sync {
    fn describe(&self, writer: &mut &mut dyn Write) -> Result;
}

macro_rules! diagnostic {
    ($wire:ident, $root:ident) => {
        struct $wire;
        impl Diagnostic for $wire {
            fn describe(&self, writer: &mut &mut dyn Write) -> Result {
                writer.write_str(concat!("struct ", stringify!($wire)))
            }
        }
        #[no_mangle]
        pub static $root: &dyn Diagnostic = &$wire;
    };
}

diagnostic!(TxLegacyWire, LEGACY);
diagnostic!(TxEip2930Wire, ACCESS);
diagnostic!(TxEip1559Wire, FEE);
diagnostic!(TxEip4844Wire, BLOB);
diagnostic!(TxEip7702Wire, AUTH);
