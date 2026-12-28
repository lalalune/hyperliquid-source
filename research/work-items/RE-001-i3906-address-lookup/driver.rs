//! Compile-only bindings for the #115 caller. No process, network or cache I/O.
#![forbid(unsafe_code)]
use anyhow::Result;
use node115_base::{
    address_lookup::{Inputs, addresses},
    curl::{Body, Prepared, Request, Temporary, WaitSpec},
    limited_display::LimitedDisplay,
};
use std::{fmt, hint::black_box, sync::LazyLock};

struct Stub;

impl Temporary for Stub {
    fn suffix() -> String {
        black_box(String::new())
    }
    fn remove(path: &str) -> Result<bool> {
        black_box(path);
        black_box(Ok(false))
    }
}
impl Body for Stub {
    fn write(&self, path: &str) -> Result<()> {
        black_box(path);
        black_box(Ok(()))
    }
}

#[inline(never)]
fn read(spec: WaitSpec) -> Result<String> {
    black_box(spec);
    if black_box(false) {
        panic!()
    }
    black_box(Ok(String::new()))
}
#[inline(never)]
fn once(prepared: Prepared<Stub>) -> Result<String> {
    prepared.output_once(read)
}

#[track_caller]
#[inline(never)]
fn load_cache(path: &str) -> Result<String> {
    black_box(path);
    black_box(std::panic::Location::caller());
    if black_box(false) {
        panic!()
    }
    black_box(Ok(String::new()))
}

#[track_caller]
#[inline(never)]
fn store(value: &String, path: &str) -> Result<()> {
    black_box((value, path, std::panic::Location::caller()));
    if black_box(false) {
        panic!()
    }
    black_box(Ok(()))
}

#[derive(Default)]
#[allow(dead_code)]
struct Options {
    every: Option<u64>,
    flags: [bool; 6],
}
#[track_caller]
#[inline(never)]
fn report(options: &Options, args: fmt::Arguments<'_>) {
    black_box((options, args, std::panic::Location::caller()));
    if black_box(false) {
        panic!()
    }
}

static PROGRAM: LazyLock<String> = LazyLock::new(String::new);

impl Inputs for Stub {
    #[inline(always)]
    fn local(&mut self) -> Result<String> {
        read(WaitSpec {
            text: "hostname -I | awk '{print $1}'".to_owned(),
            mode: 2,
        })
    }
    #[inline(always)]
    fn directory(&self) -> &String {
        &global_constants::STATIC_CONFIG.cham_dir
    }
    #[inline(always)]
    fn read_override(&mut self, path: &str) -> Result<String> {
        node115_base::file_read::read_file_to_string(path)
    }
    #[inline(always)]
    fn query(&mut self, endpoint: &'static str) -> Result<String> {
        let request = Request::<Stub> {
            connect_timeout: None,
            url: endpoint,
            output: None,
            body: None,
        };
        once(request.prepare::<Stub>()?)
    }
    #[inline(always)]
    fn store(&mut self, path: &str, value: &String) -> Result<()> {
        store(value, path)
    }
    #[inline(always)]
    fn load(&mut self, path: &str) -> Result<String> {
        load_cache(path)
    }
    #[inline(always)]
    fn warn(&mut self, message: fmt::Arguments<'_>) {
        let now = chrono::Utc::now()
            .naive_utc()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ");
        println!(
            "{} WARN >>> {} @@ {}\n",
            now,
            PROGRAM.as_str(),
            LimitedDisplay(message)
        );
    }
    #[inline(always)]
    fn diagnostic(&mut self, message: fmt::Arguments<'_>) {
        std::eprint!("{message}");
    }
    #[inline(always)]
    fn critical(&mut self, message: fmt::Arguments<'_>) {
        report(&Options::default(), message)
    }
}
fn main() {
    black_box(addresses as fn(&mut Stub) -> (String, String));
}
