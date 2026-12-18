# RE-010 #3924 · LinkStakingUser membership check

Component `action-dispatch`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6fbce5931b75a09bd725b40a4c3998483a714065. Static analysis only.
Does a request inspect the staking balance, or only require an account
entry? Can the three private callees be reproduced with two state layouts?

## Evidence

ELF virtual addresses with exclusive ends. The [dispatch scope](../RE-010-node115-action-dispatch-scope/scope.tsv)
and [entry inventory](../RE-010-node115-action-entry-inventory/entries.tsv)
give the three action 11 copies. [census.json](census.json) records their
six caller witnesses, full guard bytes, hashes, FDEs and linked references.
The verifier decodes each complete caller, guard and four local callees.

| Copy | Wrapper call | Handler call | Guard FDE | Map | Links | Raw equal |
|---|---|---|---|---|---|---|
| Central | 0x2c1d52e | 0x2cf8eca | 0x2c78640..0x2c787e9 | +0xfb0 | +0x40a0 | 393/425 |
| Timed | 0x54f5eff | 0x58c089a | 0x5611bd0..0x5611d79 | +0xfb0 | +0x40a0 | 398/425 |
| Recording | 0x552c80f | 0x58c07aa | 0x5611a20..0x5611bc9 | +0x1b20 | +0x4c10 | 398/425 |

Each caller places 20 bytes from payload +0x28 first, then the second
20-byte key. RDX addresses this pair. A leading result word of 0x1a2
marks success. The guard copies only the first key to RSP+48. At +0x22
subtracting the first map word from zero overflows for the high-bit-only
niche. In that case the root and height are at map +8 and +16. The tree
walk reads the count at node +0x1ee, compares keys at +0x110 with a
stride of 20 and descends via +0x1f0. A null root or leaf miss rejects
the request. Otherwise the compact path calls the [ring search](../RE-009-quantities-map-entry-115/README.md)
and uses zero in RAX as a hit.

Both hits lead to +0x162, adding the links offset and forwarding the
original pair to the same request core. Neither path reads a balance
after a hit. Membership alone passes this guard, even for a zero row.
The continuation can still reject the request. Both misses allocate
31 bytes. The stores at +0x12a and +0x135 copy overlapping 16-byte
chunks, then tag 0x16f and an owned string describe the error
`Staking user has no staked HYPE`. The literal is at 0x60ea56 centrally
and 0x92a621 in both upper copies.

## Implementation and comparison

[stake.rs](stake.rs) models the hybrid sorted VecDeque and BTreeMap.
The row type is an opaque 24-byte projection. The recording shift is
0xb70 for both fields. The inlined lookup takes its key by value. Removing
only its inline attribute yields two 406-byte functions with one allocation
site instead of two. The complete negative bodies and RELA fields are
retained without aligned credit.

Two fresh Rust builds agree on the functions, raw RELA records and frame
inputs. One compiler section at [bodies.bin](bodies.bin) offset 0 serves
central and timed. The recording section starts at 425. Across three
disjoint target FDEs, 1189/1275 bytes are raw equal and all 1179 bytes
outside fields match. Zero functions are raw equal. The unplaced sections
receive no target edits. CIE and CFA including padding match exactly,
with no personality, LSDA or vtable reference. Only compiler-generated
hashes on the compact function and literal may vary on archive replay.
The original names remain in the archive.

| Field offset | Kind | Verified reference |
|---|---|---|
| 0x62 | GOTPCREL | GLOB_DAT memcmp at 0x64dfb50 |
| 0x104 | PLT32 | 0x4556850, 509-byte search |
| 0x11a, 0x190 | GOTPCREL | 0x64df480 → 0x6355830, allocator |
| 0x126, 0x131 | PC32 | literal +15 and literal, both object and target checked |
| 0x16e | GOTPCREL | 0x64e7f20 → 0x469fa60, request |
| 0x1a5 | GOTPCREL | 0x64df498 → 0x141e264, allocation error |

All fields are four bytes with addend -4 except the first literal load
with addend +11. The verifier rejects one bit flip at every target byte,
each literal byte, a changed CFA and the incorrect state layout, for
458 controls per FDE. The four Rust tests cover offsets, both layouts,
both map arms, empty and multi-level trees, a wrapped ring, key order,
last-byte differences, zero rows and a propagated continuation failure.

## Reproduce

From the repository root on Linux x86-64 with locked dependencies cached.
[offline.log](offline.log) records versions and metrics. [census.py](census.py)
builds the locked ad_val_ref harness offline with four jobs for the
tikv-jemallocator rlib, then invokes rustc 1.95.0 with optimization,
overflow checks, 16 codegen units, ThinLTO, saved objects and unresolved
symbols allowed at link time. Use --write to regenerate both archives.
The release links are never run. Only synthetic tests execute using a
request double and the test allocator.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-link-membership
mkdir -p work/i30
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
rustc +1.95.0 --edition 2021 --test "$p/stake.rs" -o work/i30/stake-tests
work/i30/stake-tests
python3 -B -m unittest tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

## Results and limitations

No additional credit for the callers, compact search implementation,
allocator, request core or data. The exact account type, original source
and flags, remaining state, linked layout and complete identity gate
stay open. Next compare the shared request core at 0x469fa60 against
the distinct finalize path at 0x469fe90.
