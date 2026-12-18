# RE-012 #3921 · How is the raw response header tuple released?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Info API research allocation, rust-core cleanup. Base ba7c4626f7 and
the [raw response probe](../RE-012-info-raw-content-type-115/).
Addresses are ELF VAs, ends exclusive. Static comparison only.

## Evidence

The call at 0x2ed9394 in 0x2ed92e0 selects 0x2ef3930. In the new
build the call has a PLT32 relocation to the Axum IntoResponse
specialization for a status, header array and body. Its caller has
the same unlinked instructions as the earlier batch 10 model.

Inside the tuple converter, the call at 0x2ef39a7 uses slot 0x64dfd48
(bound to 0x146aaa0) to construct a response from Bytes. The header
insertion at 0x2ef3c98 calls 0x2f043f0. The error path loads
`failed to parse header value` at 0x61a245, calls 0x2f07390 and uses
slot 0x64dfd08 (0x146ae30). [census.json](census.json) records all
32 text relocation destinations and the four five-slot Bytes tables.
The tables are target observations. Equivalent linked source tables
and dynamic dispatch across every body kind remain open.

Three calls at 0x2ef3a98, 0x2ef3d66 and 0x2ef3edf reach 0x2ed9400.
Its end-minus-start test skips empty ranges. Otherwise it advances by
56 bytes per pair. Each iteration checks the header name's dispatch
pointer before calling through +32, then releases the value only for
nonzero capacity. The unwind loop calls 0x2ed96d0 for each remaining
pair. The separate pad at 0x2ef3e6c drops the whole one-entry array
through 0x2f021d0. Rust's pair and one-element array destructors have
identical object bytes. Their incoming calls distinguish their roles.

## Implementation and comparison

[rows.rs](rows.rs) uses the existing locked axum-core 0.3.4, bytes
1.11.1 and http 0.2.12 build. Exposing insert and append from the probe
changes inlining. Neither probe export earns credit. [bodies.bin](bodies.bin)
contains only the first two unlinked rustc symbols below.

| FDE | Raw equal | RELA fields | Placed equal | Same-size matches |
|---|---:|---:|---:|---:|
| 0x2ed9400..0x2ed94b4 | 162/180 | 5 | 180/180 | 1/240 |
| 0x2f021d0..0x2f02232 | 86/98 | 3 | 98/98 | 2/115 |
| 0x2ed96d0..0x2ed9732 | 86/98 | 3 | 98/98 | 2/115 |

The scan covers single-start FDEs and masks four bytes per source
PLT32 or GOTPCREL. Placement uses destination or slot minus four
minus field VA. Every one-byte destination shift and first-opcode
flip fails. The final row receives no additional credit. All three
CFI records and LSDA site encodings agree.

**Open tuple comparison.** Insert alone gives 1,483 bytes. Adding
append gives the correct 1,487-byte extent 0x2ef3930..0x2ef3eff.
The CFI and 18 LSDA site rows agree. After placement 63 bytes still
differ, all at offsets +0x17f through +0x1dd. The object loads the last
16 bytes first and uses different XMM registers. [census.py](census.py)
tracks the moves through +0x1e2 with the initial RAX from stack +0xe0
and disjoint stack and output storage. Both copy exactly 128 bytes
from stack +0xe0 to output +0. Shifting one load by one byte fails.
This local data-flow check supplies no tuple identity credit.

The caller's map destructor in this build is 326 versus 318 bytes.
The earlier build matched that destructor. No single linked build or
gate change is claimed. Next isolate the early load from stack +0x150
in the response copy and verify the Bytes table implementations.

## Reproduce

From the repository root with a populated Cargo cache and fresh
work directories. [build.sh](build.sh) uses rustc 1.95.0, checked
overflow, opt-level 3, two rlib and five ThinLTO staticlib codegen
units. [offline.log](offline.log) contains versions and both replays.

```sh
set -eu
p=research/work-items/RE-012-info-raw-tuple-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i30H work/i30I; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i30H/rows.sha256 work/i30I/rows.sha256
```
