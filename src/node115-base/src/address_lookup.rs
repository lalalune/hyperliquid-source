//! Address selection in Linux node #115 at 0x1562670.
//! All text, file operations and diagnostics come from the caller.

use crate::limited_display::LimitedDisplay;
use anyhow::Result;
use std::{collections::BTreeMap, fmt, net::Ipv4Addr};

/// The local and endpoint readers return the already trimmed command output.
/// A successful override is also trimmed by its reader. The cached JSON
/// string, by contrast, is returned exactly as decoded.
pub trait Inputs {
    fn local(&mut self) -> Result<String>;
    fn directory(&self) -> &String;
    fn read_override(&mut self, path: &str) -> Result<String>;
    fn query(&mut self, endpoint: &'static str) -> Result<String>;
    /// The typed file writer is instantiated with String at 0x15047a0.
    fn store(&mut self, path: &str, value: &String) -> Result<()>;
    fn load(&mut self, path: &str) -> Result<String>;
    fn warn(&mut self, message: fmt::Arguments<'_>);
    fn diagnostic(&mut self, message: fmt::Arguments<'_>);
    fn critical(&mut self, message: fmt::Arguments<'_>);
}

/// Return the local text followed by the public text. Only endpoint
/// replies undergo IPv4 validation. Failed reads can yield "N/A".
///
/// # Panics
///
/// The node unwraps the cache write after two or more endpoints agree.
pub fn addresses(input: &mut impl Inputs) -> (String, String) {
    let local = input.local().unwrap_or_else(|_| "N/A".to_owned());
    let path = format!("{}/override_public_ip_address", *input.directory());
    let public = match input.read_override(&path) {
        Ok(value) => {
            input.warn(format_args!("using override public ip address: {value}"));
            value
        }
        Err(_) => {
            let mut public = "N/A".to_owned();
            let mut ip_to_endpoints = BTreeMap::<String, Vec<&str>>::new();
            let mut n_endpoints = 0u64;
            for endpoint in ["ifconfig.me", "api.ipify.org", "icanhazip.com"] {
                match input.query(endpoint) {
                    Ok(ip) => {
                        if ip.parse::<Ipv4Addr>().is_ok() {
                            ip_to_endpoints.entry(ip).or_default().push(endpoint);
                            n_endpoints = n_endpoints.saturating_add(1);
                        } else {
                            input.diagnostic(format_args!("invalid ip address: {ip}\n"));
                        }
                    }
                    Err(error) => {
                        input.diagnostic(format_args!("unable to query ip endpoint: {error}\n"))
                    }
                }
            }
            // Zero valid replies trigger both diagnostics. A split vote
            // can also produce a warning and still have a winning pair.
            if ip_to_endpoints.len() != 1 {
                input.diagnostic(format_args!(
                    "multiple equivalence sets detected for public ip \
                     n_endpoints={n_endpoints} ip_to_endpoints={ip_to_endpoints:?}\n"
                ));
            }
            if n_endpoints < 2 {
                input.diagnostic(format_args!(
                    "unable to query enough endpoints for public ip \
                     n_endpoints={n_endpoints} ip_to_endpoints={ip_to_endpoints:?}\n"
                ));
            }
            let cache = format!("{}/last_known_public_ip.json", *input.directory());
            let mut found = false;
            for (ip, endpoints) in &ip_to_endpoints {
                if endpoints.len() > 1 {
                    public.clone_from(ip);
                    input.store(&cache, &public).unwrap();
                    found = true;
                }
            }
            if !found {
                match input.load(&cache) {
                    Ok(ip) => {
                        public.clone_from(&ip);
                        input.critical(format_args!(
                            "{} @@ [ip: {:?}]",
                            LimitedDisplay(format_args!("falling back to last known public ip")),
                            LimitedDisplay(&ip)
                        ));
                    }
                    Err(error) => input.critical(format_args!(
                        "{}",
                        LimitedDisplay(format_args!(
                            "unable to load last known public ip: {error}"
                        ))
                    )),
                }
            }
            public
        }
    };
    (local, public)
}
