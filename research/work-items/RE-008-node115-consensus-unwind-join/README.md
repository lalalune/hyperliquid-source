# RE-008 #3926 / #11364: consensus code windows joined to the existing unwind verdicts (snapshot)

- Component: `consensus`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (an address join of repository files, plus the verdicts of one rebuild of 45 consensus crates
  with the bulk packet's own `compare.py --build`). No window is registered, no gate changes. Snapshot of main `6806f9fd61` (2026-12-23); rerun [join.py](join.py) to see how far the registry has moved.

## Question

The identity gate of #3926 needs the unwind records of every consensus-owned body compared. Which registered first-party
consensus code windows already have an unwind verdict, and why do the others not?

## Method

[join.py](join.py) takes every `node115` window of `research/byte-windows/*.json` with component `consensus` and no
dependency tag, and looks up its start in
[RE-002-node115-unwind-comparison/results.tsv](../RE-002-node115-unwind-comparison/results.tsv) (bulk FDE + LSDA comparison
against compiled harness objects) and the supplement
[RE-002-i11364-build-variants/results.tsv](../RE-002-i11364-build-variants/results.tsv) (used where the bulk verdict is not
`equal`). A window without a verdict gets its packet's reason from the bulk `open.tsv`, or `not-in-bulk` when the bulk run
predates its registration. [join.tsv](join.tsv) has one row per window.

## Result ([offline.log](offline.log))

| Unwind state | Windows | Bytes |
| --- | ---: | ---: |
| `equal` (FDE and LSDA equal to a compiled object) | 254 | 108,465 |
| `not-built` (placement packet, no harness to compile) | 298 | 107,293 |
| `not-in-bulk` (registered after the bulk run) | 97 | 86,930 |
| `padding` (equal except end-of-object padding) | 4 | 1,106 |
| `build-failed` | 3 | 215 |
| **all first-party consensus windows** | **656** | **304,009** |

So unwind is compared for 254 of 656 consensus windows (36% of the bytes). The largest packets without an equal verdict are
listed at the end of offline.log. Of those, `RE-008-i3926-global-vote-53b2db0`, `RE-008-i3926-mempool-event-reports`,
`RE-008-node115-consensus-error-serialize` and `RE-001-node115-foundation-value-state-visit-seq` commit crates that
`compare.py --build` can compile; the `not-built` placement packets have no compiled object, so their unwind records
cannot be compared until the code is rebuilt from source.

Unknowns: 39 of the 402 windows without a verdict are mentioned by address in some other per-lane unwind packet. Those
packets use their own formats and are not read here, so some of the 402 may already be covered there.

## Supplement: rebuilding the consensus crates

[rebuild.sh](rebuild.sh) runs `compare.py --build` of the bulk packet (same flags, same binding rule: complete code equal outside
relocation fields, then FDE and LSDA compared over its fields) on the 45 harness crates of consensus packets listed in
[crates.txt](crates.txt), into a fresh ledger, and [supplement.py](supplement.py) writes the rows of windows that had no
`equal` verdict above into [supplement.tsv](supplement.tsv). Two crates did not build
(`RE-008-node115-consensus-arcinner-2c8e830/sync-manifest`: missing path crate `blocking`;
`RE-008-node115-consensus-identity-batch-4`: reads `node/src/consensus/rpc.rs`, which is not in the repository).

Then three probe packets with their own `build.sh` (`RE-008-node115-error-debug`, `RE-008-node115-consensus-error-ref-debug`,
`RE-008-node115-certificate-signers`) were built and their objects added with `compare.py --objects`. The certificate-signers
`build.sh` exits non-zero: its own `census.py` check stops on an LLVM `anon.*.llvm.*` symbol name it does not expect
(a reproducibility problem of that packet, recorded in offline.log); the objects were written before that check. The fix
(a `--remap-path-prefix` for the rust-src paths) is in that packet's build.sh now. Last, five packets whose build.sh takes an
output folder (`RE-008-i3926-quorum-count-595bc40` and the four `RE-008-i3926-heartbeat-*` packets) were built and added.

Then `RE-008-i3926-stake-members-595c270` (same build.sh convention) was added. A window can bind several compiled
records (two variants); [summary.py](summary.py) counts each window once, by its best record:

| Before | Now | Windows | Bytes |
| --- | --- | ---: | ---: |
| `not-built` | `equal` | 39 | 10,673 |
| `not-in-bulk` | `equal` | 12 | 21,127 |
| `build-failed` | `equal` | 3 | 215 |
| `padding` | `equal` | 2 | 398 |
| `not-built` | `padding` | 2 | 779 |

With the supplement, 310 of 656 consensus windows (140,878 of 304,009 bytes) have an equal unwind record; 4 (1,487 bytes)
differ only in end-of-object padding. The 342 others need a compiled object first. The verdicts are only as current as the
bulk packet's `compare.py`; supplement.tsv keeps its record digests (first 16 hex digits), not the raw records.
