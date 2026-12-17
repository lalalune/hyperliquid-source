#![forbid(unsafe_code)]
#![allow(dead_code)]
#![recursion_limit = "512"]
//! `Serialize` side of the #115 trading state: the type library of RE-010-alt-trading-state-json-trackers-and-value
//! with encoders in place of its decoders. Fields that the decoder defaults are left out when they equal the default.
include!("body.rs");
