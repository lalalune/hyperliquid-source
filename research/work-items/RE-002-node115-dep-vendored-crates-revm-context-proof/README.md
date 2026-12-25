# RE-002 #3929 · revm-context builder and cleanup on Linux AMD64 #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Scope is this packet only.

## Observations

The ELF agrees with RE-002-build-provenance on three revm-context vendor path
occurrences starting at file offset 0x432f18 and with RE-002-node115-vendor-inventory
on all three files. The 35 RELATIVE-backed locations include 33 journal records
at 11 distinct coordinates. Neither inventory pins this crate. The separate
z_forks/revm-precompile entry does not establish a context fork.

The wave2 ThinLTO census record 667 is a published revm-context 18.0.3 candidate
(w2b/Cargo.lock checksum bafa298114f3cab706945de14c04e73e6e6d7896302e4183dae273f968e52f80).
Its reported release profile used opt-level 3, overflow checks, thin LTO and
tikv-jemallocator 0.6.0. The ELF records rustc 1.95.0 and LLD 22.1.2.
The replay uses the retained unlinked Rust body and external-slots-link
record 1396 for 12 named fields, reproducing linked-comparison row 695.
The two remaining PLT32 calls take rsp+0x90 and r14+0x90 respectively.
Placing the cleanup at the next 16-byte boundary resolves both.

The independent object-only Rust probe drops a vector of 48-byte elements
with nested 32-byte keys. The target loop advances by 48, skips zero inner
capacities, scales inner capacity by 32 and outer capacity by 48, and clears
edx for both releases. The two GOTPCREL fields use the retained allocator
binding independently checked against the ELF RELATIVE entry. The allocator
stub cannot allocate. This models drop code only.

| Replacement candidate | FDE start | Previous raw | Replayed raw |
| --- | --- | ---: | ---: |
| node115-w2-thinlto-5bdfa50 | 0x5bdfa50 | 1212 | 1214 |
| node115-upper-twin-5bdff10 | 0x5bdff10 | 122 | 128 |

Both were already relocation-qualified. No masks, no new coverage or gate
credit. Placement uses signed S+A-P with A=-4. No target bytes enter either
candidate. The verifier checks indexed bounds against actual .eh_frame
PC-relative starts, CIE links and ranges.

All nine FF 15 calls through 0x64dfb18 compare the first 16 result bytes to
little-endian 2. On full equality they load byte +16, pass the unwrap
diagnostic, a table with +24 pointing to the TxEnvBuildError Debug candidate,
and tx.rs line 93 column 33 to 0x1680c30. See offline.log for each branch.

## Inference and limits

This supports an inlined unwrap of a builder error and access-list-shaped
cleanup. The probe layout is one compatible representation. The source type,
private changes, exact package revision, feature graph, and original linker
order remain open. Other census labels include 41.0.0 journal candidates.
The placement is local and conditional on prior external bindings. The scan
covers one call encoding and the taken error edge, without establishing
reachability, other indirect dispatch, success semantics or runtime behavior.

## Evidence

Change types: non-ui

Test results: From the repository root with the #115 FDE index, Python 3,
Capstone, pyelftools and rustc +1.95.0 on x86-64 Linux, run

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-revm-context-proof
python3 "$p/verify.py" > work/revm-context-replay.log
cmp "$p/offline.log" work/revm-context-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Both complete placements compare raw equal. Flipping one
bit in the first call displacement causes rejection even inside a relocation.

Runtime logs: [Static offline replay](offline.log). No captured code executed.
