//! Retain reconstructed transport formatters for static relocation inspection.
#![forbid(unsafe_code)]
use core::{fmt::Debug, hint::black_box};
use net_utils::gossip::BroadcastGroup;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[allow(dead_code)]
#[path = "../../../../src/node115-first-party-byte-census/src/expecting_wave3.rs"]
mod descriptions;
#[allow(dead_code)]
#[path = "../../RE-012-node115-stream-c-byte-matches/lib.rs"]
mod stream;

fn main() {
    use descriptions::*;
    black_box([
        exp_006_enum_nodeip as *const (),
        exp_053_struct_gossipprioritybidaction as *const (),
        exp_054_struct_gossipprioritygasauction as *const (),
        exp_085_struct_nodegossippriorityconfig as *const (),
        exp_174_struct_variant_gossipprioritygasauctionchange_en as *const (),
        exp_221_struct_variant_setgossippriority_params as *const (),
        stream::fp_transport_alert_config_expecting as *const (),
        stream::fp_transport_alert_config_field_expecting as *const (),
        BroadcastGroup::fmt as *const (),
    ]);
}

#[test]
fn greeting_group_and_visitor_literals() {
    // The pair is next to TcpGreeting's field strings in the #115 read-only data.
    assert_eq!(format!("{:?}", BroadcastGroup::Default), "Default");
    assert_eq!(
        format!("{:?}", BroadcastGroup::SplitClientBlocks),
        "SplitClientBlocks"
    );
    let mut buffer = String::new();
    let mut writer: &mut dyn core::fmt::Write = &mut buffer;
    descriptions::exp_006_enum_nodeip(&(), &mut writer).unwrap();
    assert_eq!(buffer, "enum NodeIp");
    buffer.clear();
    let mut writer: &mut dyn core::fmt::Write = &mut buffer;
    stream::fp_transport_alert_config_field_expecting(&(), &mut writer).unwrap();
    assert_eq!(buffer, "field identifier");
}
