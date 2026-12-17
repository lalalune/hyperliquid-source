#![forbid(unsafe_code)]
//! Node #115 `global_constants` crate reconstruction.
//!
//! Target: Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Panic `Location`s are part of the compared data, so the lines of `aws_name.rs` (213, 295) and
//! `static_config.rs` (24, 61) are evidence. Do not reflow these files.

pub mod aws_name;
pub mod chain;
pub mod json_text;
pub mod static_config;

pub use aws_name::{aws_name_path, read_aws_name_fallback, AwsName, ParseError};
pub use chain::{Chain, ChainDisplay};
pub use json_text::{parse_static_config_json, StaticConfigParseError, JSON_WHITESPACE_MASK};
pub use node115_chain_name_codec::ChainName;
pub use node115_spot_mark_codec::SpotMarkKind;
pub use static_config::{cham_dir, home_dir, read_conf, StaticConfig, STATIC_CONFIG};
