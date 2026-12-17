# RE-001 · Rebuilding 65 tracked lock scopes and eight supporting bodies

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
These five comparisons in #11149 retain the probes and measurements from
`aa3f809232a9bc21b84802f8733004e7b913e34c`. They trace acquisition,
diagnostic copies, the operation call, return values and unwind behavior.
The [snapshot](../README.md), [results](../../RE-001-node115-foundation-lock-results/README.md),
[owned](../../RE-001-node115-foundation-lock-owned/README.md),
[shared](../../RE-001-node115-foundation-lock-shared/README.md) and
[info-server](../../RE-001-node115-foundation-lock-info/README.md) packets
give the addresses, field layouts and counterexamples for each group.

## Integrated checkout

The original build scripts depend on an earlier lock type. The integrated
implementation now has generic location types and separately compiled
modules. Replacing it with the older input would remove those modules.
The [archived input](inputs/lock_id.rs) is the independent MIT Rust probe
source at Git blob `ca9d53346d8a07c4a1b6fc44632b0ba7d6f6d724`. Use
[replay.sh](replay.sh) to build the historical probes in a temporary
directory. Nothing in that directory replaces the active Rust implementation.

A strict initial replay reproduced all of the compiler bytes. The five
serialized reports differed at 139 references to private symbols.
The first 137 refer to thread-local destruction. Two concern a VecDeque
drop helper. The [recheck](compare.py) uses the existing ThinLTO checker
to allow a one-to-one renaming only of decimal promotion IDs.
The Rust paths and hashes, grouping of names, records, offsets, addends,
destinations, operands and compiled bytes remain exact. Each comparison
rejects a changed Rust hash, an out-of-range ID, a split identity and
a changed target digest. The original raw reports remain under each packet.

## Results

The [first](first.log) and [second](second.log) Linux replays give the
original and observed SHA-256 values and the reversible ID substitutions.
[The Rust log](rust.log) records 32 test invocations, including repeated
diagnostics under different capture layouts. Tests use synthetic owners,
callbacks and thread state.

| Comparison | Bodies | Compared bytes | Raw equal | Equal outside relocation fields |
| --- | ---: | ---: | ---: | ---: |
| All retained | 73 | 158,553 | 138,453 | 137,332 / 137,332 |
| First-party scopes | 65 | 157,427 | 137,477 | 136,378 / 136,378 |
| New dependency bodies at initial review | 5 | 634 | 536 | 526 / 526 |

The other three dependencies have stronger results on main at
`0x2ee16e0`, `0x2edff50` and `0x2f08b80`. Keep those prior comparisons.
At `4ba1e1514436b5dc1002ba89778ed35df49af7c6`, 70 new bodies qualify for
158,061 disjoint bytes including 138,013 raw matches. Final eligibility
depends on the registry at integration. The compiler builds preserve all
four-byte relocations and checked linker TLS transformations. The probes
leave 17 of the 140 large scopes open. Payload type identity, opaque
operations, supporting body mismatches and the rest of the component
remain open. The comparison never ran the target.

## Replay

Use the repository root, full Git history including `128c835e7`, the pinned
capture, Capstone 5.0.7, Rust 1.95.0 and cached locked dependencies.
The script creates a fresh scratch tree. A second invocation gives a separate
build. The host must support an unprivileged user and network namespace
for the isolation command below.

```sh
p=research/work-items/RE-001-node115-foundation-lock-snapshot/integration
(cd "$p" && sha256sum -c MANIFEST.sha256)
unshare -Urn bash "$p/replay.sh"
```
