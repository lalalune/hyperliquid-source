# RE-001 #11355: seven copies of the ABCI history entry cleanup

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Validated against base revision `467c448364caed6c41c5477f76e71466a83b009b`.
This packet uses static ELF analysis only; the target was never executed.

## Bounded question and selection

Which complete, unregistered `.text` FDEs are relocation-qualified copies of one
already independently rebuilt function, with equivalent callees and data? This
wave deliberately registers only the seven copies of
`node115-fp-abci-history-entry-cleanup-2dff370`, not every candidate returned by
the registry-wide search.

The search at the base revision examined 117,776 registry windows and 17,287
unregistered FDEs of at least 12 bytes. After excluding every start already in
the full 119,753-window registry, it found 59 strict candidates (21,432 bytes)
and 47 candidates with differing callees or data (28,698 bytes). The selected
seven are the largest strict group sharing one original rebuild. The other 52
strict and all 47 differing candidates remain outside this packet.

## Target evidence

Every range below is a complete `.text` FDE of 216 bytes. Each has all 192
non-relocation bytes equal to the original compiled source body. The remaining
24 bytes are six four-byte PLT32/GOTPCREL displacement fields at body offsets
27, 51, 167, 198, 206 and 212, each with addend -4. Equality is checked after
resolving those fields; raw equality is reported separately.

| Target range | Raw-equal bytes |
|---|---:|
| `0x2ca1810..0x2ca18e8` | 192/216 |
| `0x487a0c0..0x487a198` | 195/216 |
| `0x4c34730..0x4c34808` | 195/216 |
| `0x4dfa670..0x4dfa748` | 195/216 |
| `0x51c6ae0..0x51c6bb8` | 194/216 |
| `0x563c9d0..0x563caa8` | 195/216 |
| `0x5a52920..0x5a529f8` | 195/216 |

Total: seven windows, 1,512 bytes, 1,361 raw-equal bytes and zero raw-equal
windows. All seven are relocation-qualified. None reuses its origin interval or
replaces an extent-mismatch window.

`strict.json` records each field, resolved referent and comparison. The existing
six-level equivalence analysis follows calls, RIP-relative data, GOT slots,
pointer words, jump tables and read-only objects; distinct mutable objects are
not treated as equivalent. Opcode and displacement mutation are negative
controls. The registration script checks all active aligned windows, including
prior copy packets, before claiming an interval. The registry shard is
`research/byte-windows/i11355-history-entry-copies.json`, with IDs prefixed
`node115-i11355-hist-`.

## Rebuilt source and ownership

The source is the unchanged 216-byte body at offset 0 of
[RE-009-node115-abci-history-entry-cleanup/bodies.bin](../RE-009-node115-abci-history-entry-cleanup/bodies.bin),
SHA-256 `ea4bfadc75ed1425e85d82d97b7b9e8cc9928d54fe2cc446a300dc563026f515`.
Its original target is `0x2dff370..0x2dff448`. No bytes from any of these seven
copies were used as compiled source.

The source packet's Linux verifier was rerun with Rust 1.95.0. It performs two
independent 16-codegen-unit object builds and compares the extracted symbol,
bytes and RELA, with a two-unit control and mutation controls. Its build flags
are `rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes
-Awarnings -Ccodegen-units=16 -Clto=thin --emit=obj`. No link step or Cargo
dependency is involved.

The owner analysis places all seven copies in research component `abci` with
dependency `rust-core`, by the dependency rule. They are compiler-generated
cleanup glue for the independently modelled history entry, not new first-party
logic and not seven new semantic reconstructions.

## Limits

This is a bounded byte-registration result, not a component acceptance-gate
change, a whole-node build, or whole-ELF equivalence. It inherits the source
window's limitations: concrete key/value names and semantics, and whether the
last field was a set or map, remain unresolved. Component/dependency placement
is evidence-backed allocation, not proof of original source ownership. Matching
machine code does not distinguish one source instantiation from different types
that compile identically. No claim is made for callers, allocator internals,
panic handling or unrelated FDEs.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12 and capstone
5.0.7. The candidate file is transient; regenerate it on the same base before
registration.

```sh
python3 research/work-items/RE-001-node115-exact-copy-registration/search.py --search
python3 -B research/work-items/RE-009-node115-abci-history-entry-cleanup/verify.py
python3 research/work-items/RE-001-node115-i11355-history-entry-copies/register.py
python3 -m unittest tests.test_i11355_history_entry_copies -v
python3 -m unittest tests.test_exact_copy_registration_115 -v
make verify test catalogue-check
```

The original `tests.test_exact_copy_registration_115` suite has a pre-existing
failure at this base: its label check for `node115-dcopy-41d5000` disagrees with
the independently edited registry label. A clean detached worktree at
`467c448364caed6c41c5477f76e71466a83b009b` reproduces the same failure without
this packet. It is unrelated to the seven new IDs and is not repaired here.
`make verify` and `make catalogue-check` pass. The broader 3,297-file test
inventory was attempted sequentially and then in eight deterministic shards,
but was stopped after unrelated base/registry mismatches and uncached offline
Cargo dependencies made it non-actionable; no complete-suite pass is claimed.

[offline.log](offline.log) retains the substantive commands and results,
including that baseline control. `MANIFEST.sha256` covers this packet's files.
