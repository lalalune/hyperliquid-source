#![allow(dead_code)]
use std::{collections::BTreeMap as Tree, hint::black_box, net::Ipv4Addr};
// Layout probe from the default stores and the destruction order at 0x158afa0.
// The names and the precise key types are not part of the comparison.
#[derive(Default)]
pub struct Settings {
    text_a: Option<String>,
    text_b: Option<String>,
    text_c: Option<String>,
    text_d: Option<String>,
    text_e: Option<String>,
    nested: Tree<String, Tree<String, Vec<String>>>,
    pairs: Tree<String, (String, Option<String>)>,
    l1: Vec<String>,
    l2: Vec<String>,
    l3: Vec<String>,
    hosts: Tree<String, Ipv4Addr>,
    text_f: Option<String>,
    by_chain: Option<Tree<u8, String>>,
    text_g: Option<String>,
    text_h: Option<String>,
    by_chain2: Option<Tree<u8, String>>,
    text_i: Option<String>,
    rest: Tree<String, serde_json::Value>,
}
const _: () =
    assert!(std::mem::size_of::<Settings>() == 448 && std::mem::offset_of!(Settings, hosts) == 400);

use integrated::{daily_liner, file_read, restart};
#[path = "../../../src/node115-base/src/settings.rs"]
mod settings;

fn home() -> &'static String {
    &global_constants::STATIC_CONFIG.home_dir
}
// No settings are opened by this probe. Keep the decoded result opaque.
fn decode(d: file_read::Document) -> anyhow::Result<Settings> {
    black_box((|_| Ok(Settings::default())) as fn(file_read::Document) -> anyhow::Result<Settings>)(
        d,
    )
}
pub fn load() -> Settings {
    settings::load(&global_constants::STATIC_CONFIG.cham_dir, home, decode)
}
pub fn roots() {
    black_box(drop as fn(Settings));
    black_box(load as fn() -> Settings);
    black_box(read_path as fn(&str) -> anyhow::Result<Option<Settings>>);
}
pub fn read_path(path: &str) -> anyhow::Result<Option<Settings>> {
    settings::read_optional(path, home, decode)
}
