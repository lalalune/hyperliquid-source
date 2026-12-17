# RE-002 #3929 · Three node #115 itoa u64 caller boundaries

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope is foundation / vendored-crates / itoa. Base `9878560a2cbe8d5243df253037a08aae046fe9cd`.
These are candidate replacements for existing partial comparisons in docs/PROGRESS.md.
No additional FDEs, first-party credit, registry edits or gate changes.

| Writer ELF VA (exclusive end) | Direct call site | Prior equal | Replay equal | Placement |
|---|---|---:|---:|---|
| 0x25fba40..0x25fbb82 | 0x22f8517 | 294 | 322 | signed peer |
| 0x46ef580..0x46ef6c2 | 0x4594040 | 314 | 322 | signed peer with shared u32 table |
| 0x4dfe400..0x4dfe542 | 0x4d94af7 | 294 | 322 | elimination trial |

## Observations

[Inventory](../RE-002-node115-vendor-inventory/inventory.json) lists src/lib.rs.
[Provenance](../RE-002-build-provenance/provenance-115.json) records no version in the path.
The ELF has one z_vendor/itoa/src/lib.rs path at 0x43eb44. Its RELATIVE pointers
include 28 descriptors with length 53, line 224, column 1. The 1.0.11 probe
emits that coordinate with a shorter local path. Only writer text is compared
byte for byte. The location object is checked separately with the deployed path.

[Earlier signed work](../RE-002-node115-itoa-link/README.md) used unsigned helpers
as anchors. This reverse check reuses the pinned writers.rs probe and takes
the signed peer at 0x25fb780 as observed target data. Its prior placement
depended on the unsigned helper, so these two results are correlated.
The adjacent 0x46ef430 u32 writer identifies the same 200-byte table as the
[JSON signed writer](../RE-002-node115-json-vec-integers-link/README.md) at
0x4671060. Each signed peer supplies three agreeing table LEAs and two agreeing
location LEAs. Sharing the location across the corresponding writers is an
inference. The third trial excludes that writer's displacement sites from a
.text RIP-relative LEA byte search. Exactly one of 34 tables and one of 28
locations remain unused. Accidental byte hits and other addressing modes
limit this heuristic.

The two GOTPCREL slots resolve via RELATIVE entries to helpers loading distinct
add and subtract overflow messages. The probe supplies the relocation kinds,
symbol roles and addends. Apply S+A-P with the GOT slot as S for indirect calls.
All 21 fields resolve without masks or copying target code. For each writer,
the verifier checks indexed extents against raw .eh_frame records, all 13
branch destinations against instruction starts, and both indirect calls.
Each caller decodes from its FDE start through a direct call and an immediate
move from RAX or RDX, consistent with consuming the returned string slice.
Caller field meanings, runtime reachability and downstream panic handling remain open.

## Evidence

Change types: non-ui

Test results: Linux AMD64, make doctor and make verify, then the replay below.
Exact tool versions, archive hashes and text hashes are in [offline.log](offline.log).
Both public itoa releases retain MIT OR Apache-2.0 terms. Obtain missing inputs
from https://static.crates.io/crates/itoa/itoa-VERSION.crate and place them
under work/itoa/ with those filenames. The verifier checks pins before extraction.
Use an existing work/index/node-115-fde.tsv from the target checkout.

```bash
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-itoa-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" work/itoa/itoa-{1.0.11,1.0.19}.crate > work/itoa/replay.log
cmp "$p/offline.log" work/itoa/replay.log
```

Proof of change: 902 to 966 equal bytes across the three candidates, including
28 gained under the trial. Using a different identical table breaks 12, 12 and
9 bytes. Substituting line 215 for 224 fails descriptor validation. Flipping
one bit at each relocation separately fails equality. With rustc 1.95.0,
opt-level 3 and overflow checks enabled, 1.0.19 emits a 23-byte u64 section
and fails the full extent requirement. This distinguishes these builds only.
Other releases, local edits outside the observed behavior, original compiler
options, private forks and the precise Cargo graph remain unresolved.

Runtime logs: [offline.log](offline.log) records static verification only.
No node or probe execution.
