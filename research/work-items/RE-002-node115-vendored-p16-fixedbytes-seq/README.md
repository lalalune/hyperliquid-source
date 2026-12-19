# RE-002 vendored-crates p16: alloy-primitives `FixedBytes<N>` `FixedVisitor::visit_seq` (serde_json `SliceRead`; N = 32, 8, 256, 20)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed.

Status: **four windows, relocation-qualified match** (every byte outside the recorded relocation fields is equal).
Upstream code: alloy-primitives 1.7.3 `bits/serde.rs` `FixedVisitor::<N>::visit_seq` instantiated for
`serde_json::de::SeqAccess<serde_json::read::SliceRead>` (`B256`, `FixedBytes<8>`, `FixedBytes<256>` and `Address` read from
JSON byte arrays). Tagged
`dependency: vendored-crates`, component `foundation`. Not first-party credit.

| #115 FDE | N | bytes | raw equal | equal outside relocation fields | only direct caller |
| --- | --- | --- | --- | --- | --- |
| `0x3d44b70..0x3d44cb4` | 32 | 324 | 286 | 284/284 (10 fields) | `0x3d411c0` (1,692 B) |
| `0x3d44760..0x3d44b6f` | 8 | 1,039 | 960 | 955/955 (21 fields) | `0x3d42560` (1,651 B) |
| `0x3d45670..0x3d45830` | 256 | 448 | 407 | 404/404 (11 fields) | `0x3d41860` (1,658 B) |
| `0x3d466a0..0x3d46d86` | 20 | 1,766 | 1,637 | 1,634/1,634 (33 fields) | `0x3d41ee0` (1,650 B) |

The callers are serde_json `deserialize_any` for each visitor and are not registered here.

Observations (from `offline.log`), shown for N = 32: the body reads 32 elements with `has_next_element` (`0x3f4cb30`) and the u8 reader
(`0x3f86140`), then probes a 33rd element and drops a discarded `serde_json::Error` inline (ErrorCode::Io calls
`drop_in_place::<std::io::Error>` `0x3d57fc0` by pointer; Message frees its string; the 0x28-byte `ErrorImpl` box is freed
with `_rjem_sdallocx`). The length-error path calls the `len_error` closure `0x3d472e0` (already registered elsewhere)
with 0x21 = N + 1. N = 8 and N = 20 are unrolled (the loop over N elements is expanded); N = 256 keeps the loop. Some relocation
fields name the harness `.text` section (calls to local functions such as the `len_error` closures); `verify.py` resolves
every field to its #115 destination. The `len_error` closures (`0x3d472e0`, `0x3d47030`, `0x3d46f90`, ...) are registered
by other packets.
The part list's label for this row was a neighbour's name, not this function.

## Build devices (harness/src/lib.rs)

These are settings that make rustc and LLVM reach the #115 inlining; they are not claims about #115's source layout.

- `codegen-units = 5` (harness Cargo.toml) and one `inline(never)` `from_slice` reader per N (modules `a`, `a2`).
  `sweep.py` rebuilds the same source at 1, 3, 4, 5, 8, 16 and 32 units and prints which bodies still match
  (`sweep.log`): 3 and 5 units give all four bodies; 4, 8, 16 and 32 give shorter bodies; at 1 unit the instances are
  inlined into their callers.
- `co::all` decodes 15 other types through all three serde_json readers so that `has_next_element` and `deserialize_u8`
  stay outlined and `next_element_seed::<u8>` is inlined, as in #115.
- `co::f` takes the address of `drop_in_place::<std::io::Error>`. In exploratory builds without it (not logged), LLVM
  promoted the argument of the unit-local copy, so the call site loaded the value (`mov rdi,[r14+8]`) where #115 passes
  a pointer (`lea rdi,[r14+8]`).
- serde_json 1.0.152, the release the shared version table gives for #115.
- Crate set, lockfile and the jemalloc shim come from `RE-002-node115-deps-wave-alloy-serde` (package names kept).

Exploratory variants that are not logged and not relied on: smaller company sets and the alloy census `json16` build
did not give the #115 body.

## How to reproduce

`python3 research/work-items/RE-002-node115-vendored-p16-fixedbytes-seq/verify.py` builds `harness/` twice from clean
(`cargo +1.95.0 build --release --offline --locked`, `CARGO_INCREMENTAL=0`,
`RUSTFLAGS="-Csymbol-mangling-version=v0 -Clink-arg=-Wl,--emit-relocs"`), requires identical builds, runs seven tamper
controls, compares the v0-named instance with the #115 body and resolves each relocation field in #115. `offline.log` is
the full output, `sweep.log` the codegen-unit control; `tests/test_vendored_p16_fixedbytes_seq_115.py` rechecks the committed bodies without building.
The harness uses the repository's vendored crate trees (`[patch.crates-io]` paths under `src/`). MIT licensed.
