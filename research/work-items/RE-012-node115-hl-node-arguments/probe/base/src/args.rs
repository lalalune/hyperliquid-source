//! The parts of clap 2 that the node reads.
use std::{collections::HashMap, ffi::OsString};

pub struct MatchedArg {
    pub occurs: u64,
    pub indices: Vec<usize>,
    pub vals: Vec<OsString>,
}

#[repr(C)]
pub struct ArgMatches {
    pub usage: Option<String>,
    pub args: HashMap<&'static str, MatchedArg>,
    pub subcommand: Option<Box<SubCommand>>,
}

#[repr(C)]
pub struct SubCommand {
    pub name: String,
    pub matches: ArgMatches,
}

impl ArgMatches {
    /// 0x4e4ca30.
    pub fn value_of<S: AsRef<str>>(&self, name: S) -> Option<&str> {
        if let Some(arg) = self.args.get(name.as_ref()) {
            if let Some(v) = arg.vals.first() {
                return Some(v.to_str().expect("unexpected invalid UTF-8 code point"));
            }
        }
        None
    }

    pub fn subcommand(&self) -> (&str, Option<&ArgMatches>) {
        self.subcommand
            .as_ref()
            .map_or(("", None), |sc| (&sc.name[..], Some(&sc.matches)))
    }
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
