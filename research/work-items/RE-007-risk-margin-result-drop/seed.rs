// SPDX-License-Identifier: MIT
mod jem_shim;
use node115_risk_margin_table_serde::MarginTableSerde;
use rmp_serde::decode::Error;
use std::{hint::black_box, ptr::drop_in_place};

#[global_allocator]
static GLOBAL: jem_shim::JemShim = jem_shim::JemShim;

fn main() {
    black_box(drop_in_place::<Result<MarginTableSerde, Error>> as unsafe fn(*mut _));
    black_box(drop_in_place::<std::io::Error> as unsafe fn(*mut _));
}
