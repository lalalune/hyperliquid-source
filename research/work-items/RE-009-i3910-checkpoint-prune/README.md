# RE-009 #3910 · Count-based checkpoint pruning

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e8398345f8 with the [path collector](../RE-009-i3910-checkpoint-paths/README.md).
Static comparison of one complete maintenance routine. The storage allocation
follows the [inventory](../RE-009-node115-storage-mapped-inventory/inventory.tsv)
and [DbHome implementation](../../../src/node115-db/src/db_home/maintenance.rs).
The dispatcher is accounted for separately under ABCI. No gate change.

## Evidence

All addresses are ELF VAs. The call at 0x4d98d59 in the
[dispatcher](../RE-009-node115-abci-maintenance-identity/README.md)
uses slot 0x64e9548 after loading 100 into ESI. It selects
0x38c51f0..0x38c56e4, 264 instructions, 1,268 bytes, FDE 0x121e484.

| Observation | Interpretation in prune.rs |
| --- | --- |
| 0x38c5217 calls 0x4468e30. Negation overflow at 0x38c522c returns the second word. | Propagate a scan error. The [producer](../RE-009-i3910-home-scan/README.md) returns owned path and height rows. |
| 0x38c5259 skips ordering below two rows. At 0x38c55e0 counts 2–20 reach 0x436cb90. Larger counts use 0x64e9268 to 0x36f2690. | Stable descending unsigned height, consistent with the [sort reconstruction](../RE-009-node115-retention-row-count/stable-partition/README.md). |
| 0x38c529f passes two origin pointers, capacity, end and count to 0x3d5dab0. Zero output length jumps to 0x38c5537. | Skip the retained prefix, move the remaining paths, return early for an empty tail. |
| 0x38c52b5 calls 0x1629690. The print at 0x38c5431 uses the count and first and last optional references, with a 24-byte path stride. | Warn only for a nonempty tail. The timestamp, inner message, outer warning and removal name agree across all 119 literal bytes. |
| 0x38c54e6 calls R14 loaded via 0x64e0928, resolving to 0x1500a60. A true result reaches 0x1561530 at 0x38c550d with remove_dir and zero ECX. A nonzero result calls the first table entry at 0x38c551d. | Recheck each directory, use the default retry schedule and discard the error before continuing. The actual error vtable and filesystem effects are unresolved. |

## Implementation and comparison

Two fresh builds reproduce 1,130/1,268 bytes before relocation and
1,120/1,120 outside 37 compiler RELA operands. [bodies.bin](bodies.bin)
holds unmodified object text. [census.json](census.json) preserves raw
differences, addresses, peer hashes, exception data and negative bodies.
The verifier checks the entire STT_FUNC section against the FDE, all ten E8
and 27 RIP-relative operand positions, and each dynamic slot. Only four
bytes per PLT32 (10), PC32 (14) or GOTPCREL (13) are excluded. The usual
addend is -4. Addends +20 at +0x11d and +0x435 and +4 at +0x12c address
the lazy state at +24 and string view at +8 from 0x64f0190.

Observed bindings agree for repeated symbols. The verifier checks 19
registered code destinations, the unwind PLT stub, Once table header and
two method slots, initializer pointer and once.rs:219:20. CFI matches
after resolving frame references. CIE 0x103d604 uses personality slot
0x64efa28 to 0x5cad7b0. All 68 LSDA bytes at 0x2d0394 agree. Each of
1,268 independent low-bit changes, an entry shift and a truncation fails
the comparison with fixed bindings. These checks use observed addresses.
They do not independently reconstruct the linker layout.

The same objects reproduce the cleanup functions 0x38eb3a0 (120 bytes),
0x38fb3b0 (124) and 0x3d61740 (143) outside two allocator operands each.
All six resolve through 0x64df4a0. These existing windows get no new credit.

Following the caller's compiler symbols within both split archives also
identifies five existing helpers. These comparisons test whether the
formatting and sort specializations agree in this caller's build context.

| Linked VA | Role | Raw agreement | Outside RELA | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x436cb90 | Insertion sort | 178/178 | 178/178 | 0 |
| 0x3915780 | Debug for optional path | 307/341 | 305/305 | 9 |
| 0x41cae90 | Chrono DelayedFormat | 13661/14641 | 13557/13557 | 271 |
| 0x46dd7f0 | Display through reference | 15/19 | 15/15 | 1 |
| 0x41ca900 | LimitedDisplay | 100/120 | 100/100 | 5 |

The five FDEs agree on size and CFI with four extra trailing DW_CFA_nop
bytes in the Chrono and LimitedDisplay objects. The 80 Chrono LSDA bytes
agree. Each compiler RELA field is four zero bytes, with its own symbol,
type and addend recorded. The verifier checks repeated bindings within
each function and existence of dynamic slots. It leaves transitive code,
format table contents and nested indirect dispatch open. The 19-byte
reference forwarder has a shared code shape, so its bytes alone cannot
identify the formatted type. No helper receives additional credit.

Moving the sort into the caller crate yields 1,267 bytes. The driftsort
call uses PLT32 at +0x46b instead of GOTPCREL at +0x46c and the LSDA
changes. The split build emits a 478-byte collector with 44 LSDA bytes.
The separate collector profile reproduces 486 and 28 respectively.
A single build matching both functions remains open.

The probe models the home as an opaque borrowed String. The scan, clock,
directory predicate and retry boundaries use external Rust declarations.
The initializer is a local model and retaining a retry function pointer
keeps its argument boundary. The actual home layout, lazy label source,
shared error types, helper implementations, original crate graph and
compiler flags remain unproved. No linked program or whole-ELF claim.

## Reproduce

Run at repository root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
GNU ar 2.42 and rustc 1.95.0 (LLVM 22.1.2). The build uses the existing
locked maintenance probe dependencies including chrono 0.4.38, anyhow
1.0.105 and tikv-jemallocator 0.6.0. The split probe uses 16 codegen units
for the order rlib and eight for the ThinLTO static library, import limit
100, opt-level 3 and checked overflow. Neither static archive is executed.

```sh
q=research/work-items/RE-009-i3910-checkpoint-prune
for i in a b; do
    bash "$q/build.sh" "work/prune17$i"
    python3 -B "$q/census.py" "work/prune17$i" > "work/prune17$i.log"
    cmp "$q/offline.log" "work/prune17$i.log"
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test -j2 --locked --offline --release --manifest-path src/node115-db/Cargo.toml --target-dir work/checktests17 --test checkpoint_large_sort --test checkpoint_large_maintenance --test checkpoint_maintenance -- --test-threads=1
```

[Offline log](offline.log) covers the static comparison. Four existing
synthetic DbHome tests passed for tied heights, alias rechecks, retry
exhaustion and scan errors. They exercise the local implementation only.
Next isolate the collector unwind difference in this calling context.
