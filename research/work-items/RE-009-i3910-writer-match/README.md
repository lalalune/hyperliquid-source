# RE-009 #3910 · Placement and unwind of the paired archive writers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All target addresses below are ELF VAs, with exclusive range ends. Static,
offline evidence. No execution of the captured ELF or the stub-linked build.

The [registered row probe](../RE-009-i3910-storage-dec24-row-writes/) found
matching unlinked Rust. Can we place those bodies without reading the target
writers? We used the registry at `3ec973d625a1aced38545d4d46000651ed099323`.
The same inputs and 23 selected anchors persist at
`70774d905140c38319b3759aa2cc9a803b50af6c`.

| FDE range | Raw equal | Equal outside all fields | Fields with separate evidence | Bytes with those fields placed | With tracker order assumption |
|---|---:|---:|---:|---:|---:|
| Height 0x57c49f0..0x57c5120 | 1,723 | 1,684 | 38/39 | 1,836/1,840 | 1,840/1,840 |
| Transaction 0x57c5120..0x57c58cf | 1,845 | 1,807 | 39/40 | 1,963/1,967 | 1,967/1,967 |

The conservative result excludes the two four-byte tracker displacements.
They depend on the compiler-order inference below. Both FDEs are already
registered in `research/byte-windows/fp-storage-3910-dec24-row-writes.json`.
This packet adds no windows, ownership, denominator or gate credit.

## Prediction

[rebuild.sh](rebuild.sh) uses the original unmodified
[harness](../RE-009-i3910-storage-dec24-row-writes/harness/) with the registered
options, two empty Cargo homes and one job. Each build reproduces
`bodies.bin`. The entry symbols are `put_height` and `put_place`. The code
retains the probe's fallback spelling differences, redundant maximum, and
stand-ins. The probe does not implement the full node or RocksDB.

[place.py](place.py) seals [prediction.json](prediction.json) before the
comparison. It verifies the full file digest, reads the unwind index and
uses disjoint ranges for all per-function inputs. During prediction
`disjoint` excludes the two writers, FDEs, LSDAs and the shared CIE.
The original registered destination list and the older interpreter's
lookup table have no role in choosing placements. This is a retrospective
test with known candidate addresses. The script reproduces the result from
the disjoint inputs.

- The two calls at 0x5b57909 and 0x5b57973 in the [archive forwarder](../RE-009-i3910-archive-forward/)
  supply the code addresses. The first passes a hash and a height. The
  second passes a transaction hash and a height/index record.
- Each four-byte displacement is computed as `S + A - P`, using the compiler
  RELA addend -4 and the address of the field. No instruction bytes change
  outside the actual relocation fields. v0 crate-hash and back-reference
  indices are normalized only in symbol text, as in the registered probe.
- [anchors.json](anchors.json) records independent source windows. Every
  anchor's complete FDE and byte digest are verified. For GOTPCREL, the
  destination is the unique slot in `.got` with the required GLOB_DAT
  name or RELATIVE callee. This avoids picking the separate PLT records of
  `memcmp` and `memcpy`. The exceptional return goes to the unique PLT
  stub jumping through the JUMP_SLOT of `_Unwind_Resume`.
- The PLT32 edges to the clock, concatenation, drop of the buffer pair,
  DB write, I/O error drop and unsigned encoder also have disjoint direct
  calls. The 274-byte pair serializer references the same two field names
  as its JSON sibling. The current build reproduces 242/242 nonfield bytes
  of the pair serializer, 137/137 of the clock, 370/370 of concatenation
  and 186/186 of the I/O error drop. Their own relocation masks remain
  separate. No helper coverage is added.
- Each 477-byte journal body calls its line writer at +0x13c. Starting at
  0x4e3c1e0 leads via 0x50dfa20 to unsigned formatting at 0x50fc010. Starting
  at 0x4e3ab60 leads via 0x50e32a0 to 0x5b57620 and the two literal names
  `blockNumber` and `index`. That independently distinguishes the journals.

## Residual ambiguity

Both [candidate entry initializers](../RE-009-i3910-table-entry-count/)
come from the very same 1,438-byte Rust object. Every outgoing field,
including the three observed startup-cell references, has the same
destination, offset, type and addend in both. That comparison identifies
the pair {0x51eb7f0, 0x51ebd90} without deciding which value type it serves.
The registered row build references a single generic entry symbol.

[specialize.sh](specialize.sh) makes two scratch copies and carries the
value type into the tracker closure. It keeps its *stand-in* lookup
type-dependent using the value's size so LLVM retains both specializations.
The 349-byte stand-ins are an experiment in ordering, never replacements
for the 1,438-byte implementations. All writer bytes, exception programs
and non-entry relocations are checked against the unmodified build. Reversing
the order of the two writer and extra-user declarations has no effect on
the result. Both builds emit the Place entry in section 3, the u64 entry
in section 5, and link them in the same order. The Place and u64 journals
also occur in that order in both builds and in the independent target
formatter evidence.

Assigning the two entry slots in that order gives the exact remaining
calls. Reversing them disagrees at height +0x1ac and +0x1ad, and transaction
+0x191 and +0x192. Keep the **entire fields** [+0x1ac,+0x1b0) and
[+0x191,+0x195) open for unconditional identity until stronger linkage
evidence identifies the twins. This experiment cannot prove the original
type names, crate partitioning or the whole-node link order.

## Exception and behavioral checks

The FDEs at 0x1376924 and 0x1376978 are each 84 bytes, 73 raw-equal.
The complete records are identical after computing the CIE back-reference
and two PC-relative fields. The neighbouring FDEs for 0x57c48f0 and
0x57c58d0 bound both the FDE and LSDA sequences. The preceding table has
24 bytes. Each compiler LSDA has 87 encoded bytes plus one zero pad, all
88 identical at 0x3cd85c and 0x3cd8b4. The shared 32-byte CIE at 0x103d604
has 28 raw-equal bytes and matches fully after placing the indirect
personality via the unique RELATIVE slot 0x64efa28 for 0x5cad7b0.
The personality identity follows the [prior unwind study](../RE-009-i3910-checkpoint-rayon/census.py).
This proves those 376 metadata bytes only.

[comparison.json](comparison.json) and [instructions.tsv](instructions.tsv)
preserve byte counts, the complete object/placed/target disassembly and
mutation counts. Each of 79 displacement shifts, two swapped destinations,
3,807 code bit flips, five EH shifts and 376 EH bit flips rejects equality.

[traces.py](traces.py) reuses the [earlier interpreter](../RE-009-i3910-open-pair/verify.py)
after placement. All 630 [synthetic results](traces.tsv) including allocation,
growth and sized-free sequences agree across the target and rebuilt objects.
These use shared helper contracts. Output rows are in the exact order of
`verify.cases()` and equal the last four columns of the earlier traces.
Each writer reaches 27 relocation sites on the ordinary and returned-error
paths. The same 24 branch, call and argument controls reject their mutations.

[unwind.py](unwind.py) injects synthetic faults at every one of 11 covered
calls in each body. It checks frame recovery, callee-saved slots, ownership,
sizes and exception token on the path to resume. Each of the target, old
object and new object passes 42 scenarios per function, 252 runs in all.
The 528 controls cover bypassed cleanup, exception tokens and sizes.
[unwind.tsv](unwind.tsv) identifies the former missing free site. A two-byte
prefix gives a key of length 34. Journal failure frees it at 0x57c50e0,
while serializer failure frees it at 0x57c508f. The older height object
shared +0x6d8. The rebuilt object restores separate sites +0x6f0 and
+0x69f. The simulations exercise synthetic unwind states without an OS
unwinder, live database or persistence test.

## Offline replay

Use Linux x86-64, rustc 1.95.0, LLVM 22.1.2, GNU binutils, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. Run from the repository root with
the registered row harness, vendored serialization crates, entry-count
records, archive-tx-placement readers and frozen open-pair packet available.
The full recipe is in [run.sh](run.sh). The recorded run is [offline.log](offline.log).

```sh
set -euo pipefail
p=research/work-items/RE-009-i3910-writer-match
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/registry.py" | cmp - "$p/anchors.json"
d=work/writer-check
bash "$p/run.sh" "$d"
for name in prediction.json comparison.json instructions.tsv traces.tsv unwind.tsv; do
    cmp "$p/$name" "$d/$name"
done
```

Use a fresh scratch name. Raw GNU nm addresses of the disposable executable
are properties of the probe link, and can vary with linker or checkout.
The comparison uses their order only. The two row fields discussed above,
separate helper and data placement, joint linkage and whole-ELF identity
remain distinct obligations.

### Control with both Entry calls withheld

`python3 -B "$p/bounded.py"` replays the compiler placement in
[prediction.json](prediction.json) with only the two layout-dependent
operands returned to their original zero values. The complete slices in
[bounded.bin](bounded.bin) therefore use 77 disjoint field bindings. The
two remaining four-byte fields are listed in [bounded.json](bounded.json).
The separate 3,807-byte prediction remains a layout control.

### Joint build and active comparison

[The joint experiment](joint/README.md) compiled both writers with the two
typed Entry scans and predicted their relative layout before consulting
the writer operands. It confirms the two tentative bindings under the
common translation of each pair. The registry uses [placed.bin](placed.bin),
the two decoded `body_hex` arrays in [prediction.json](prediction.json)
in file order, checked against [both joint results](joint/verified.json).
The earlier [bounded comparison](bounded.json) remains available without
that relative layout assumption. Check the two manifests independently.
