// SPDX-License-Identifier: MIT
use codec::Tif::{Alo, FrontendMarket, Gtc, Ioc, LiquidationMarket};

#[no_mangle]
pub static TIF_NAMES: [&str; 5] = [
    Alo.as_str(),
    Ioc.as_str(),
    Gtc.as_str(),
    FrontendMarket.as_str(),
    LiquidationMarket.as_str(),
];
