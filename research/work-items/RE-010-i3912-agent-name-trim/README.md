# RE-010 · #3912 · ApproveAgent name trim helper (0x44b6f90)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF
virtual addresses. The captured node was only read, never executed.

## Result

One complete #115 function, 0x44b6f90..0x44b7012 (130 B), matches a rebuilt Rust 1.95.0
ThinLTO function outside its five relocation fields: 111 of 130 bytes are raw-equal and the
other 19 lie in the four-byte call and GOT fields. Every one of the 110 non-field bytes is
flipped once and each flip is rejected.

```rust
fn trimmed(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() { None } else { Some(t.to_owned()) }
}
```

## Observations (from #115)

- Only caller: 0x44b74bf inside 0x44b7020 (1,720 B, not registered). 0x44b7020 references
  `valid_forever` and `valid_until` and calls `str::trim_matches` 0x44e5300 three times; it is the
  name parser that `src/action-dispatch/src/agent.rs` models (`parse`, doc comment 0x44b7020).
- 0x44b6f90 calls `trim_matches` 0x44e5300 (registered as rust-core, 663 B), tests the trimmed
  length, writes `0x8000000000000000` (the `Option<String>` None niche) for an empty result,
  otherwise allocates with `_rjem_malloc` through the GOT and copies with `memcpy`. A negative
  length goes to the capacity-overflow handler, a failed allocation to the allocation-error handler.
- No other #115 function has these bytes outside the five fields (masked search of `.text`).

## Attribution

The part list allocated this function to action-wire by address, and the owner table names
action-wire only from that inventory. The code belongs to the ApproveAgent name handling, so the
window is registered under `action-dispatch`. It is first-party code, not a published crate.

## Method

`harness/` is a single binary crate (tikv-jemallocator 0.6.0 and repository-vendored
dependencies only, no crates.io registry entries in Cargo.lock). `parse` and `other` are build
devices, not claims about #115: without more users of `str::trim` LLVM inlines `trim_matches`
and the helper grows to 760 B. With them `trim_matches` stays out of line at 663 B, as in #115.

`packet.py` is the script of RE-001-i3925-p01-agent-time-inline, unchanged. It picks the rebuilt
function by symbol and masked equality with the #115 `.eh_frame` FDE. The relocation field values
are decoded from #115; each destination is checked against what the object names: `trim_matches`
is function-equal, the two allocation-error handlers are GOT slots to function-equal code,
`memcpy` is the external GOT slot, and `_rjem_malloc` is a GOT slot to C code outside the Rust
objects (reported as not in build).

## Reproduce

```sh
sh research/work-items/RE-010-i3912-agent-name-trim/rebuild.sh "$TMPDIR/ant"
python3 -B research/work-items/RE-010-i3912-agent-name-trim/packet.py --verify
python3 tools/run_tests.py --only tests/test_agent_name_trim_115.py
```

`offline.log` holds the commands and outputs from a fresh build.

## Open

0x44b7020 (the parser itself, 1,720 B) is not rebuilt here.
