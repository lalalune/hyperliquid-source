// SPDX-License-Identifier: MIT
#![allow(non_snake_case, non_upper_case_globals)]
use std::fmt::{Formatter, Result};

pub trait Describe: Sync {
    fn describe(&self, out: &mut Formatter<'_>) -> Result;
}

macro_rules! visitor {
    ($name:ident, $kind:literal) => {
        pub mod $name {
            use super::*;
            struct Marker;
            impl Describe for Marker {
                fn describe(&self, out: &mut Formatter<'_>) -> Result {
                    out.write_str(concat!($kind, " ", stringify!($name)))
                }
            }
            #[no_mangle]
            pub static $name: &dyn Describe = &Marker;
        }
    };
}

visitor!(DeployerState, "struct");
visitor!(GrowthMode, "enum");
visitor!(Hip3ApprovedUserState, "struct");
visitor!(DexDisabledState, "enum");
visitor!(Hip3SubDeployerActionVariant, "enum");
visitor!(Hip3StarState, "struct");
visitor!(Hip3Deployer, "tuple struct");
visitor!(Hip3Schema, "struct");
visitor!(SubDeployers, "tuple struct");
visitor!(SetSubDeployerInput, "struct");
