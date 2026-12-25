# RE-010 · Spot classification during action admission

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Addresses are linked virtual addresses.

## Recovered flow

The second shared admission check at 0x2c206b0 dispatches on a key
through the five relative entries at 0x60a744. Two arms classify spot
assets. They begin with 1 as the proposed user class.

| Key | Site | GOT slot | Target | Argument |
|---|---|---|---|---|
| Token | 0x2c207ab | 0x64e4ec8 | 0x3c07600 | exchange +0xd8 and token index |
| Spot market | 0x2c20816 | 0x64e7a08 | 0x3c49e70 | exchange +0x90 and pair index |

The pair path bounds-checks a vector of 32-byte rows. It uses only
the first word of the row. The panic location 0x6476678 resolves to
`l1/src/spot_meta.rs`, line 590, column 25. Both paths use the same
lookup sequence in [spot_classes.rs](../../../src/action-dispatch/src/spot_classes.rs).

1. Membership in the ordered set at exchange +0x290 returns 1 immediately.
2. If the index map at +0xd8 lacks the token, return 0. Otherwise
   read the mapped word at +0x10 in the 24-byte bucket.
3. Use that word as the key of the map at +0x168. An absent record
   returns 1. A present record returns 2 on a valid map.

The singleton comparison at 0x3c07710 reads a key at bucket +0x98.
The related call at 0x46aa6a7 to the same lookup helper 0x3ed2280
is followed by multiplication by 160 at 0x46aa6c8 and 0x46aa6cc.
The opaque 144-byte value in the harness models this layout. Its
fields and the original names of the three classes are unknown.
As in the Rust containers, the projection assumes valid indices
inside the maps and non-null storage for nonempty buckets.

The pair return jumps back to the token test at 0x2c207b1.
Zero advances to the next key. Both nonzero classes contribute true
to the merge at 0x2c208b3. Conflicting contributions reach error
0x19f. This explains why the existing admission projection can use a
single set of classified tokens. The new API also preserves the
distinction between 1 and 2 for callers that need the return byte.

## Comparison and scope

Both second-check dependencies belong to asset metadata. This attribution
uses the pair panic location and the identical exchange fields referenced
by the token path. Neither adds to the 105 mapped dispatch FDEs.
The admission loop itself remains a separate comparison.

The first small build kept map access out of line and yielded 186 and
241 bytes. Instantiating insertion and lookup in a second codegen unit
reproduced both full function extents. The helper emits no target bytes.
[records.json](records.json) retains the complete FDE and STT_FUNC
bounds, input hashes, raw differences, relocation fields, linked operands
and consumer checks. The [object bytes](rebuilt.hex) have 814 raw-equal
bytes out of 878. Neither body is raw-equal. All 806 bytes outside the
18 four-byte PLT32, PC32 and GOTPCREL operands agree. Those fields have
addend −4 and their destinations are checked separately. The callee
bodies, data contents, unwinding and full component identity remain open.

## Evidence

Change types: non-ui

Test results: Linux x86-64, base `043140db1f03cf49f10d462436a5f385ad28abb3`.
Two locked dependency builds reproduced the comparisons. Four Python
tests and 44 release tests passed. Clippy passed with existing vendored
secp256k1 cfg warnings. Reproduce from the repository root with the
locked crates available offline.

```sh
t=research/work-items/RE-010-node115-admission-spot-classes
export PYTHONDONTWRITEBYTECODE=1
python3 "$t/verify.py" --rebuild
python3 -m unittest -v tests.test_action_dispatch_spot_classes_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
(cd "$t" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [Rust tests](../../../src/action-dispatch/tests/spot_classes.rs)
exercise lookup precedence, missing mappings, different token and record
indices, pair bounds and the user-class merge. Python controls independently
change all 18 destinations, relocation addends, strides, record offsets,
result bytes, both classifier slots, the key table and the nonzero test.

Runtime logs: [validation.txt](validation.txt) records the offline rebuilds
using `--deps`, controls, release and Clippy summaries. Repository-wide
tests are tracked separately. No node execution.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:590:25` (spot pair index) in 0x3c49e70. The harness indexed the
pair inside the shared helper `pair_class` (`src/action-dispatch/src/spot_classes.rs`). `roots` now reads the base token
through `spot_meta::base_token` in `l1/src/spot_meta.rs` (a `[path]` module copied with the other inputs, placed on that line
and column by padding; name provisional) and resolves its class directly; `pair_class` itself is unchanged.
`rebuilt` bodies are identical (rebuilt.hex unchanged, 426 / 462 raw equal as before). records.json changed only in the
input digests and one anon constant index. The `--rebuild` path fails offline on this box (hashbrown 0.14.5 is not
available to that harness); validation.txt records the build used instead (same locked versions from vendored copies).
