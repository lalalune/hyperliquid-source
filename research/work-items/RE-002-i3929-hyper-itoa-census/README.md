# RE-002-i3929-hyper-itoa-census

- **Issue**: `#3929` (node #115 unwind-start denominator growth, lower half of `.text`)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Source builds**: rustc 1.95.0 ThinLTO objects (`RUSTFLAGS="-C save-temps"`, `opt-level=3`, `overflow-checks`,
  `lto="thin"`, jemalloc) of two committed harnesses that pin **`itoa = 1.0.11`**:
  `harness-h1` (hyper 0.14.29, h2 0.3.26, tracing 0.1.41 with `log`, log 0.4.35 with `max_level_off`) and
  `harness-hf` (hyper 0.14.16 + hyper-tls 0.5.0, same tracing config). Build commands are in `offline.log`.
- **Attribution**: `component = "foundation"`, `dependency` = `vendored-crates` (hyper, http) or `rust-core`.
  Published-crate code; no first-party credit, no gate change.
- **Claim status**: observation for the byte comparisons; inference for the itoa version and the TypeId explanation.

## Finding

The vendored hyper h1 encoders call a local integer formatter that returns `(ptr, len)` in `rax:rdx`
(target call `0x2e5bf77 -> 0x2e5a4f0`, then `mov rbx, rdx`). The earlier harnesses lock `itoa = 1.0.19`, whose
formatter call is compiled differently; there `<hyper::proto::h1::role::Server as Http1Transaction>::encode` is
12,106 B and `Server::encode_headers_with_original_case` is 9,006 B (22 B too long each; control sizes from the
committed `RE-002-i3929-h2-tracing-log-census/harness` build objects are in `offline.log`). With `itoa = 1.0.11` both
have the exact target lengths, 12,084 B and 8,984 B, and equal instruction sequences.

## Result

7 previously unregistered lower-half `.text` FDEs (23,177 B) now have a same-extent comparison window:

| Target | Bytes | Dependency / crate | Outcome | Raw-equal bytes |
| --- | ---: | --- | --- | ---: |
| 0x14d3480 | 296 | rust-core / core | relocation-qualified | 266 |
| 0x1713ad0 | 296 | rust-core / core | relocation-qualified | 264 |
| 0x17aa9f0 | 296 | rust-core / core | relocation-qualified | 264 |
| 0x26a0e80 | 296 | rust-core / core | relocation-qualified | 264 |
| 0x2e54dc0 | 925 | vendored-crates / http | relocation-qualified | 809 |
| 0x2e5a640 | 8,984 | vendored-crates / hyper | relocation-qualified | 8,377 |
| 0x2e5ef30 | 12,084 | vendored-crates / hyper | unmatched (same extent) | 11,196 |

- Relocation-qualified (equal outside relocation fields): 6 windows, 11,093 B. Largest:
  `Server::encode_headers_with_original_case` at 0x2e5a640 (8,984 B).
- Unmatched: `<Server as Http1Transaction>::encode` at 0x2e5ef30 (12,084 B). Its instruction sequence equals the
  target, but four `movabs` immediates differ (`nonreloc_diff.py`, output in `offline.log`). They are the hashbrown
  probe constants of two `http::Extensions::get::<T>()` lookups (map pointer loaded from `rax+0x60`), derived from the
  `TypeId` of the looked-up hyper types. Inference: `TypeId` depends on the crate `-C metadata` hash, which differs
  between a registry build and the node vendored-path build, so these 32 bytes are not reproducible from a registry
  rebuild. The window is registered as unmatched.
- The four 296 B `rust-core` windows are separate target copies of `<&T as Debug>::fmt` compared with one rebuilt h2
  body (a `debug_tuple` of `StreamId`). All four load the same name literal (`StreamId` at 0x459bb0) and the same
  map/tuple punctuation literals, and call a 419 B integer Debug copy in their own code region. A fifth same-length
  copy at 0x29af3f0 loads `Bytecode` (0x458d08) and calls a 195 B field formatter, so it is a different type; it is
  excluded (`EXCLUDED_TARGETS` in `census.py`) because relocation masking would hide the different literal and callee.
- Raw-equal windows: 0; raw-equal bytes over all windows: 21,440.
- `harness-hf` contributed no further window (its candidates were already registered or rejected).

## Selection rule (census.py, same as RE-002-i3929-harness-same-extent-wave3)

1. Target FDE: complete `.eh_frame` `.text` FDE below the midpoint 0x3c04e80, at least 64 B, not overlapping any
   registered window (registry and shards) or work-item extent.
2. Candidate: a harness-object function of exactly the same length, not from a harness workspace crate.
3. Accepted when the capstone mnemonic sequence equals the target one, or at least 90% of non-relocation bytes are
   equal, and the target body has no `lea` to a first-party panic Location.
4. `byte_progress.compare` decides raw / relocation-qualified equality; unmatched candidates are registered as unmatched.

## Limits (unknowns)

- Short bodies (the 296 B `core` windows) can be identical code for different generic instantiations; labels name the
  candidate symbol only.
- Relocation targets are not compared.
- Only itoa 1.0.11 and 1.0.19 were built; versions 1.0.12 to 1.0.18 were not tested.
- Negative: the parked jsonrpsee-core `MethodResponse::response` gap (2,494 B rebuilt vs 2,500 B target) does not
  change with itoa 1.0.11 (local probe, not part of this packet).

## Reproduce

Run the commands at the top of `offline.log` (two harness builds and the `census.py --build` call), then:

    python3 research/work-items/RE-002-i3929-hyper-itoa-census/census.py --verify
    python3 research/work-items/RE-002-i3929-hyper-itoa-census/nonreloc_diff.py
    python3 tools/register_census_delta.py research/work-items/RE-002-i3929-hyper-itoa-census

Static analysis and local rebuilds only; the captured binary is never executed.
