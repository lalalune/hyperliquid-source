# RE-007 #3916 native filtered cursor and absent phases

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At 9aaa9f4cd0497d05627f5e1d6c8b3dc4e164bd8a the logical filter used
u64 payloads and required an outer map. The collector comparison also
required a supplement. The new src/node115-oracle-nested-keys/src/native_filter.rs
supports independently absent outer, active and supplemental cursors,
88-byte values and separate borrowed selection cells. No dependency changes.

## Reproduce

From repository root with rustc 1.95.0 and Python 3.12.3 as in results.txt,
using the existing static interpreter and locked crate on Linux x86-64

```bash
set -eo pipefail
p=research/work-items/RE-007-node115-nested-key-iterator-source/native-filter
bash "$p/replay.sh" | diff - "$p/results.txt"
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Change types: non-ui

Test results: Three crate tests pass. Two independent optimized probe builds
agree with both statically interpreted bodies on 64/64 streams each.
Runtime logs: results.txt records source hashes, exclusive ELF VA FDE limits,
four decoded collector calls and all polls. No captured execution.
Proof of change: Each 6-bit mask selects active, outer and supplement presence,
inner and outer tree storage, then an outer miss. Rings wrap at physical
head 6. Trees have two six-entry leaves around key index 6, itself a hit
under the all-ones selection. Collapsing the outer hit selection to 17
breaks all 16 applicable streams per body. Absent child cells have null
pointers in synthetic memory. Both child tags must be 3 on two terminal polls.

Raw bytes in ../../RE-007-oracle-nested-map-115/instructions.tsv show
0x5acedb7 dispatching outer state, 0x5aceed8 reading the supplement at
+0xb8 and 0x5aceedf (4883f803) testing absence. Exhaustion stores tag 3
at 0x5acf026 (49c70703000000). The ring advances by 96 at 0x5acefd0
and loads row+24 at 0x5acefe0. The tree calls 0x5139a50 at 0x5acefa3
and reads value+16 at 0x5acefb4. See sibling filter-cursors for selection
handoff and tree/ring context. The second body independently passes.

## Limits

Field names and optional cursor types are inferred. Rust layout assertions
check sizes and offsets, without importing raw pointers or assuming enum
tag stability. Synthetic states do not prove upstream reachability. Opaque
words have no assigned economics. No byte masks, identity or gate requested.
Next compare compiled tree iteration helpers including panic data bindings.
