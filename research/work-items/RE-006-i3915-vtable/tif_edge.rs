// SPDX-License-Identifier: MIT
//! Retain both borrowed formatter instances from one Tif declaration.
#![forbid(unsafe_code)]
use std::fmt::Debug;
use std::hint::black_box;

pub mod separate {
    #[derive(Debug)]
    pub enum Tif {
        Alo,
        Ioc,
        Gtc,
        FrontendMarket,
        LiquidationMarket,
    }
}

use separate::Tif;

fn erase<T: Debug>(value: &T) -> &dyn Debug {
    value
}

fn main() {
    black_box(erase::<Option<Tif>> as *const ());
    black_box(<&Tif as Debug>::fmt as *const ());
    #[cfg(two_borrows)]
    black_box(<&&Tif as Debug>::fmt as *const ());
}
