//! Synthetic I/O for the node #115 address selector.
use anyhow::{Result, anyhow, ensure};
use node115_base::address_lookup::Inputs;
use std::fmt;

pub struct Scenario {
    pub local: Option<&'static str>,
    pub text: Option<&'static str>,
    pub replies: [Option<&'static str>; 3],
    pub cached: Option<&'static str>,
    pub write_fails: bool,
    pub events: Vec<String>,
    root: String,
    next: usize,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            local: Some("local text"),
            text: None,
            replies: [None; 3],
            cached: None,
            write_fails: false,
            events: Vec::new(),
            root: "root/".to_owned(),
            next: 0,
        }
    }
}

impl Inputs for Scenario {
    fn local(&mut self) -> Result<String> {
        self.events.push("local".into());
        self.local
            .map(String::from)
            .ok_or_else(|| anyhow!("local error"))
    }
    fn directory(&self) -> &String {
        &self.root
    }
    fn read_override(&mut self, path: &str) -> Result<String> {
        self.events.push(format!("override {path}"));
        self.text
            .map(String::from)
            .ok_or_else(|| anyhow!("no override"))
    }
    fn query(&mut self, endpoint: &'static str) -> Result<String> {
        self.events.push(format!("query {endpoint}"));
        let reply = self.replies[self.next];
        self.next += 1;
        reply
            .map(String::from)
            .ok_or_else(|| anyhow!("unavailable"))
    }
    fn store(&mut self, path: &str, value: &String) -> Result<()> {
        self.events.push(format!("store {path} {value}"));
        ensure!(!self.write_fails, "cache write failed");
        Ok(())
    }
    fn load(&mut self, path: &str) -> Result<String> {
        self.events.push(format!("load {path}"));
        self.cached
            .map(String::from)
            .ok_or_else(|| anyhow!("unreadable"))
    }
    fn warn(&mut self, args: fmt::Arguments<'_>) {
        self.events.push(format!("warning {args}"));
    }
    fn diagnostic(&mut self, args: fmt::Arguments<'_>) {
        self.events.push(format!("diagnostic {args}"));
    }
    fn critical(&mut self, args: fmt::Arguments<'_>) {
        self.events.push(format!("critical {args}"));
    }
}
