// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alt_state_decode::{oracle_hip3::Template, votes::TemplateId};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(not(control))]
type Row = (TemplateId, Template);
#[cfg(control)]
type Row = (Template, TemplateId);

const _: () = assert!(std::mem::size_of::<Row>() == 152);

fn main() {
    black_box(std::ptr::drop_in_place::<Vec<Row>> as *const ());
    black_box(std::ptr::drop_in_place::<Row> as *const ());
    black_box(std::ptr::drop_in_place::<Template> as *const ());
}
