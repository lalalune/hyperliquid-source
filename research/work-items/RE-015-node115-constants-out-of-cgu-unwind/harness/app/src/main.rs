//! Unwind build: the table-data-identity link root plus scratch_name_pair (pairs node 0x1568d80).
//! Link root for the node #115 `global_constants` comparison. It is built, never run.
//! Every compared `global_constants` body comes from `src/global-constants`; this file only
//! keeps the bodies alive and instantiates the serde_json entry points that other node crates use.
use global_constants::{AwsName, Chain, STATIC_CONFIG};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let cfg = &*STATIC_CONFIG;
    println!("{} {} {} {}", cfg.home_dir, cfg.cham_dir, cfg.code_dir, cfg.aws_name);
    let _ = black_box(global_constants::aws_name_path());
    let _ = black_box(global_constants::read_aws_name_fallback());
    let _ = black_box(global_constants::home_dir());
    let _ = black_box(global_constants::cham_dir("/tmp"));
    let _ = black_box(global_constants::read_conf("/tmp"));
    let s = black_box(String::from("{}"));
    let _ = black_box(serde_json::from_str::<serde_json::Value>(&s));
    let _ = black_box(std::env::var_os("HOME"));
    let c = black_box(serde_json::from_str::<Chain>(&s));
    let _ = black_box(serde_json::from_value::<Chain>(black_box(serde_json::Value::Bool(true))));
    let u = serde::de::value::BoolDeserializer::<serde::de::value::Error>::new(black_box(true));
    let _ = black_box(<Chain as serde::Deserialize>::deserialize(u));
    let _ = black_box(global_constants::static_config::scheduled_factor());
    let _ = black_box(global_constants::static_config::scratch_name_pair());
    let _ = black_box(serde_json::from_str::<AwsName>(&s));
    if let Ok(c) = c {
        println!("{c}");
        AwsName::assert_non_local_chain(black_box(c));
    }
}
