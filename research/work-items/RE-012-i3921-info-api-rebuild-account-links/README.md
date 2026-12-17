# RE-012 #3921: close account-response serializer call relocations

Component: info-api (account and position response encoding). Linux x86-64
hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/reference checkout: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Independent MIT analysis; existing MIT Rust census probes are rebuilt unchanged.
No node execution, network services, shared-registry edits or gate changes.

## Gap and result

The registry already contains these three complete FDEs under `risk`;
this packet does **not** add functions or component coverage. The prior
`RE-007-alt-serde-visitor-links` comparisons still masked 26 operands.
This packet binds those operands to named field-writer records and unique
read-only anchors and compares the resulting **entire** bodies without masks.
It adds 97 equal bytes to those prior placements, not 1,357 newly covered bytes.

| Serializer | Original ELF VA extent | Previous raw equality | Current raw equality | New bindings |
| --- | --- | ---: | ---: | ---: |
| MarginSummary | `0x2f13cb0..0x2f13dff` | 315/335 | 335/335 | 5 |
| ApiPosition | `0x2f06b30..0x2f06d96` | 566/614 | 614/614 | 13 |
| ClearinghouseStateApi | `0x2f13fb0..0x2f14148` | 379/408 | 408/408 | 8 |

These are **compiler-template code comparisons with explicit callsite
specialization**, not complete typed Rust implementations. The original
census probes contain abstract K1/K2 payloads and padding. Different callsites
of a probe symbol may bind to different real payload serializers. Rebinding
those ELF relocation fields proves the stated machine-code correspondence;
it does not prove that linking the unmodified probe produces the node's
behavior. No captured instruction bytes are copied into the candidate.

## Evidence and interpretation

`observations.txt` retains actual readelf FDE records, three incoming xrefs,
and compact Capstone instructions with original bytes. Coordinates are ELF
VAs; `.text` file offsets are VA minus `0x1000`. Every instruction decodes,
and internal branch destinations land on decoded instruction boundaries.
The callers are FDEs at `0x2ec59e0`, `0x2ec9e60`, and `0x2efa180`.
The selected evidence is range-limited, not a whole-function census.
The catalogue seed record contains no inferred-address seeds.

New call bindings distinguish the concrete wire paths:

- All four margin-summary fields use `0x2ebfd30`, the quoted binary64
  amount field writer. Position size/value/PnL/ROE/margin and account
  maintenance/withdrawable share that writer.
- Position coin uses `0x2ec25a0`; leverage uses `0x2ec2ac0`;
  both optional prices use `0x2ec4170`. The two outlined fields are
  maxLeverage at `0x2f071e0` and cumFunding at `0x2f070e0`.
- Clearinghouse summaries use `0x2ec59e0`, assetPositions uses
  `0x2f15e40`, and the unsigned time field uses `0x2ebf720`.

These semantic names are interpretations supported by the prior
`RE-012-position-integer-115/{account-response,position-json,clearinghouse-json}`
packets and the referenced helper evidence. The new observation is exact
caller relocation closure. `comparison.json` records every destination,
prior placement, body digest, compiler symbol and helper source digest.
Helper extents are checked against the pinned target. Seven of nine helper
candidates are raw equal; the coin and u64-entry candidates are not. Their
existing evidence paths and mismatching hashes remain explicit; no helper
identity is newly credited.

The `szi` key has two longer matching schema sequences in `.rodata`.
An initial short-anchor check correctly failed. The final anchor extends
through `specialStatuses` and must be unique. The initial guessed `time`
context was corrected to observed bytes `timemeanbodylhvt`. Closing-brace
anchors are `}agentAddress` and `}descriptiondisp`. These are read-only
placement constraints, not claims about the original linker algorithm.
Target call operands were inspected during research; this is not a claim
of blind or zero-peeking discovery. The replay resolves the named registry
bindings and unique anchors before comparing the measured bodies.

## Reproduce

From repository root in the authorized Linux checkout:

```sh
bash research/work-items/RE-012-i3921-info-api-rebuild-account-links/reproduce.sh
(cd research/work-items/RE-012-i3921-info-api-rebuild-account-links && sha256sum -c MANIFEST.sha256)
```

Requirements: cached dependency sources and Rust 1.95.0
`59807616e (2026-04-14)`, GNU binutils 2.42, Capstone 5.0.7,
pyelftools 0.33. The script uses the two existing locked Wave 3/4 Cargo
harnesses, `--offline --locked --release`, x86_64-unknown-linux-gnu,
ThinLTO, overflow checks, `-C save-temps`, and at most two jobs.
It does not execute either harness. Intermediate files stay under `work/`.
The replay checks compiler-symbol bytes **and actual ELF relocation
geometries** against the prior compiler records, reconstructs inherited
placements from unlinked compiler bytes, then applies only declared
PC32/PLT32 relocations. `linked.bin` is the resulting compiler candidate.

## Validation and remaining gaps

See `validation.txt` for actual commands/results. Two independent target
directories rebuild the selected unlinked bodies to the same recorded hashes;
all three final files agree. All 51 relocation-shift controls, 1,357
individual byte flips, and six shifted boundaries are rejected. Exact FDE
ends and complete instruction decoding supply positive boundary controls.
`make doctor verify` passed (9,654 packet manifests / 70,560 entries), and
`make reproduce` reproduced both retained inventories. Full-suite and shared
catalogue validation remain coordinator-owned.

Git freshness could not be established: the initial `git pull --ff-only
origin main` eventually failed with `fatal: fetch-pack: invalid index-pack output`.
Bounded `git fetch origin main` attempts exited 124 after 60 seconds and
30 seconds with empty logs (the latter immediately before committing). Results are bound to the
explicit checkout above; do not describe it as freshly synchronized main.

No new semantic implementation, integrated response execution, allocation
identity, CIE/LSDA equality, vtable/data-layout closure, or whole-ELF identity
is established. The function bounds are authenticated by FDEs, but unwind
program equality is not measured. Existing numeric and JSON fixture tests
are prior evidence, not newly rerun behavior tests. Next recover typed
payloads replacing the abstract census fields and close the coin/u64
helper mismatches before claiming an executable response serializer closure.
