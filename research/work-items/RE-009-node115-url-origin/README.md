# Node #115: URL origin helper (0x15a05e0) matched from Rust source

0x15a05e0 sits next to the `base/src/http_client.rs` constructor and returns `scheme://host[:port]` for
a URL string. `src/main.rs` rebuilds it:

```rust
pub fn base_url(url: &str) -> anyhow::Result<String> {
    let url = url::Url::parse(url)?;
    let mut s = format!("{}://{}", url.scheme(), url.host_str().unwrap_or_default());
    if let Some(port) = url.port() {
        let _ = write!(s, ":{}", port);
    }
    Ok(s)
}
```

Built with rustc 1.95.0 (ThinLTO, 256 codegen units, overflow checks, tikv-jemallocator 0.6.0, url 2.5.4,
anyhow 1.0.86), `base_url` is 681 B like #115 0x15a05e0-0x15a0889 and equal to it outside the 19 relocation
fields. `match.py` binds 16: `Parser::parse_url`, `slice_error_fail`, `format_inner`, `fmt::write`,
the `&str` and `u16` `Display` functions, the `url::ParseError` to `anyhow::Error` conversion
(0x14ccae0, shared with the identical chrono conversion), the allocator calls and `handle_error`. The 3
unbound are the two `url` panic locations (their path text is the node vendored path) and the
`String` `fmt::Write` vtable. `rebuilt.bin` holds the objects as compiled; no field is filled from the
target.

## Limits

- The function name and the owning file are not shown by the bytes; it is registered under `foundation`
  beside the other `base` code at 0x15a02d0.
- `main` calls it through a function pointer: called directly, rustc drops the `mov rax, r15` that
  returns the result pointer (678 B), so in the node the function has callers that use that register.
- `controls.py`: `.unwrap()` on the port `write!` (747 B), `port_or_known_default()` (919 B) and a
  direct call to an `inline(never)` copy (678 B) do not match.

## Reproduce

    ./build.sh OUT                 # prints OUT/release/deps
    python3 match.py --object OUT/release/deps
    python3 match.py --verify      # no build needed
    python3 controls.py SCRATCH

`offline.log` is the recorded output of these commands.
