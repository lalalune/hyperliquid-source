//! Independently authored clean-room Rust reconstruction of 9 first-party
//! `node/src/hl_node.rs` FDEs in Linux x86-64 node #115:
//! - `0x564d390..0x564d6d8` (840 B): `parse_non_validator_opts` (`hl_node.rs:57..58`)
//! - `0x564df90..0x564e0e9` (345 B): `clap` validator closure for `Chain`
//! - `0x564e0f0..0x564e19b` (171 B): `clap` validator closure for `String`
//! - `0x56544b0..0x56546c0` (528 B): `clap` validator closure for `u64`
//! - `0x56546c0..0x56547cc` (268 B): `clap` validator closure for `NodeIp`
//! - `0x56547d0..0x5654913` (323 B): `clap` validator closure for `bool`
//! - `0x5654920..0x5654a8d` (365 B): `clap` validator closure for `User` (`CoreError::InvalidUser`)
//! - `0x5654a90..0x5654bea` (346 B): `clap` validator closure for `Address` (`anyhow::Error`)
//! - `0x5655d60..0x5655dd3` (115 B): `str::to_owned` helper called by `parse_subcommand`

#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::fmt;
use std::rc::Rc;
use std::str::FromStr;

use hl_deps::{
    fmt_core_error, Address, AnyhowErr, ArgMatches, Chain, ErrInner, NodeIp, ReplicaCmdsStyle,
};

#[inline(never)]
fn is_present(m: &ArgMatches, name: &str) -> bool {
    if std::hint::black_box(false) {
        panic!("{} {:?}", name, m as *const _);
    }
    std::hint::black_box(false)
}

#[inline(never)]
fn value_of<'a>(m: &'a ArgMatches, name: &str) -> Option<&'a str> {
    if std::hint::black_box(false) {
        panic!("{} {:?}", name, m as *const _);
    }
    std::hint::black_box(None)
}

#[inline(always)]
fn clone_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    out.push_str(s);
    out
}

pub struct NonValidatorRunOpts {
    pub write_user_clearinghouse_states: Option<String>,
    pub write_trades: bool,
    pub write_fills: bool,
    pub write_raw_book_diffs: bool,
    pub write_order_statuses: bool,
    pub write_misc_events: bool,
    pub write_hip3_oracle_updates: bool,
    pub write_system_and_core_writer_actions: bool,
    pub disable_output_file_buffering: bool,
    pub batch_by_block: bool,
    pub stream_with_block_info: bool,
    pub serve_evm_rpc: bool,
    pub serve_info: bool,
    pub replica_cmds_style: ReplicaCmdsStyle,
}

#[inline(never)]
pub fn parse_non_validator_opts(matches: &ArgMatches) -> NonValidatorRunOpts {
    let write_trades = is_present(matches, "write-trades");
    let write_fills = is_present(matches, "write-fills");
    let write_raw_book_diffs = is_present(matches, "write-raw-book-diffs");
    let write_order_statuses = is_present(matches, "write-order-statuses");
    let write_misc_events = is_present(matches, "write-misc-events");
    let write_hip3_oracle_updates = is_present(matches, "write-hip3-oracle-updates");
    let write_user_clearinghouse_states =
        value_of(matches, "write-user-clearinghouse-states").map(clone_str);
    let write_system_and_core_writer_actions =
        is_present(matches, "write-system-and-core-writer-actions");
    let disable_output_file_buffering = is_present(matches, "disable-output-file-buffering");
    let batch_by_block = is_present(matches, "batch-by-block");
    let stream_with_block_info = is_present(matches, "stream-with-block-info");
    let serve_evm_rpc = is_present(matches, "serve-evm-rpc");
    let serve_info = is_present(matches, "serve-info");
    let replica_cmds_style: ReplicaCmdsStyle = value_of(matches, "replica-cmds-style")
        .unwrap()
        .parse()
        .unwrap();
    NonValidatorRunOpts {
        write_user_clearinghouse_states,
        write_trades,
        write_fills,
        write_raw_book_diffs,
        write_order_statuses,
        write_misc_events,
        write_hip3_oracle_updates,
        write_system_and_core_writer_actions,
        disable_output_file_buffering,
        batch_by_block,
        stream_with_block_info,
        serve_evm_rpc,
        serve_info,
        replica_cmds_style,
    }
}

#[inline(never)]
fn str_to_owned_priv(s: &str) -> String {
    s.to_owned()
}

pub fn use_str_to_owned(s: &str) -> String {
    let x = str_to_owned_priv(s);
    std::hint::black_box(x)
}

#[inline(never)]
fn fmt_anyhow_inner(inner: &ErrInner, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if std::hint::black_box(false) {
        panic!("anyhow");
    }
    if std::hint::black_box(false) {
        return Err(fmt::Error);
    }
    std::hint::black_box((inner as *const _, f));
    Ok(())
}

struct AnyhowWrap(AnyhowErr);

impl fmt::Display for AnyhowWrap {
    #[inline(always)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_anyhow_inner(self.0 .0, f)
    }
}

struct AddrWrap(Address);

impl FromStr for AddrWrap {
    type Err = AnyhowWrap;

    #[inline(always)]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<Address>().map(AddrWrap).map_err(AnyhowWrap)
    }
}

#[repr(u16)]
enum CoreError {
    V0([u64; 13]) = 0,
    InvalidUser = 0xb3,
}

impl Drop for CoreError {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(false) {
            panic!("drop");
        }
        std::hint::black_box(self as *mut _);
    }
}

impl fmt::Display for CoreError {
    #[inline(always)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_core_error(self as *const _ as *const u8, f)
    }
}

struct UserWrap(Address);

impl FromStr for UserWrap {
    type Err = CoreError;

    #[inline(always)]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<Address>()
            .map(UserWrap)
            .map_err(|_| CoreError::InvalidUser)
    }
}

#[inline(never)]
fn register_validator<F>(f: F) -> Rc<dyn Fn(String) -> Result<(), String>>
where
    F: Fn(String) -> Result<(), String> + 'static,
{
    std::hint::black_box(Rc::new(f))
}

#[inline(never)]
pub fn validator_chain() -> Rc<dyn Fn(String) -> Result<(), String>> {
    register_validator(|s: String| s.parse::<Chain>().map(|_| ()).map_err(|e| e.to_string()))
}

#[inline(never)]
pub fn validator_string() -> Rc<dyn Fn(String) -> Result<(), String>> {
    register_validator(|s: String| s.parse::<String>().map(|_| ()).map_err(|e| e.to_string()))
}

#[inline(never)]
pub fn validator_u64() -> Rc<dyn Fn(String) -> Result<(), String>> {
    register_validator(|s: String| s.parse::<u64>().map(|_| ()).map_err(|e| e.to_string()))
}

#[inline(never)]
pub fn validator_node_ip() -> Rc<dyn Fn(String) -> Result<(), String>> {
    register_validator(|s: String| s.parse::<NodeIp>().map(|_| ()).map_err(|e| e.to_string()))
}

#[inline(never)]
pub fn validator_bool() -> Rc<dyn Fn(String) -> Result<(), String>> {
    register_validator(|s: String| s.parse::<bool>().map(|_| ()).map_err(|e| e.to_string()))
}

#[inline(never)]
pub fn validator_user() -> Rc<dyn Fn(String) -> Result<(), String>> {
    register_validator(|s: String| s.parse::<UserWrap>().map(|_| ()).map_err(|e| e.to_string()))
}

#[inline(never)]
pub fn validator_address() -> Rc<dyn Fn(String) -> Result<(), String>> {
    register_validator(|s: String| s.parse::<AddrWrap>().map(|_| ()).map_err(|e| e.to_string()))
}
