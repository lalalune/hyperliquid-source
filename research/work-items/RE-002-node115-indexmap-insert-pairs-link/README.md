# RE-002 · IndexMap insertion pairs in Wave 13

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Eleven existing [Wave 13](../RE-002-node115-wave13-monomorph-census/)
`IndexMapCore::insert_full` FDEs match exactly after placing 280 fields.
Agreement rises from 9,721 to 10,834 bytes. All original IDs are retained.
The final comparison has no masked bytes. Helpers and other runs receive
no additional credit.

| First run | Second run | Bytes per FDE | Rehash GOT slot |
| --- | --- | ---: | --- |
| 0x26ed6b0 | 0x3ecac10 | 1,090 | 0x64e6240 |
| 0x26edfe0 | | 924 | 0x64e6260 |
| 0x26ee380 | | 924 | 0x64e6270 |
| 0x26efbc0 | 0x3ed14d0 | 1,026 | 0x64e62d0 |
| 0x26f0410 | | 924 | 0x64e62f0 |
| 0x26f2730 | | 924 | 0x64e6370 |
| 0x26f3be0 | 0x3ed10f0 | 991 | 0x64e63c0 |
| 0x26f5740 | | 924 | 0x64e6410 |

## Reconstruction

The [report](linked-comparison.json) contains source and target digests,
all predictions, ordered slots, decoded outside transfers, assignments
and controls. The [field report](partial-comparison.json) lists the
placement totals.

1. Authenticate the original 17 FDEs and compiler sections. Four shapes
   compiled from public IndexMap 2.10.0 reproduce the Wave 13 bytes
   and relocation layouts. The historical labels used 2.7.1. Identical
   code leaves the exact original source version open.
2. Exclude all 17 FDEs before [grouping outside insertions](../RE-002-node115-indexmap-insert-link/).
   Direct reserve targets separate three runs with 24, 24 and 32
   landmarks. Each run uses one component of the source descriptor graph.
   The third run contains 32 adjacent grow and rehash pairs in a span of
   33 possible pairs. The first run alone references its pairs in strictly
   increasing address order.
3. Interleave the nine held-out first-run starts with the 24 observed
   landmarks and assign consecutive pairs in address order. This predicts
   all 24 observed ranks. Eight of the nine new assignments also have a
   complete disjoint third-run witness and matching compiler shapes for
   both helper FDEs. Check the grow size against both reserve arguments.
4. For the second run, transfer only the three unique first-run shapes.
   Require that the selected rehash destination be unused by its 24
   observed insertions. Use the second run's own direct reserve calls
   and panic descriptors. Hold out the five indistinguishable 924-byte
   assignments and the 913-byte first-run case without a matching
   rehash specialization. These six retain their prior status.
5. The helper search masks compiler fields only during discovery. Score
   all bytes after freezing placements. All 1,326 alternate placements
   and all 280 shifts by eight fail. Flipping one bit at each byte
   independently fails all 10,834 comparisons.

The order is a hypothesis specific to this run. No general linker rule
or complete dependency identity follows. The remaining duplicate pairs
need independent caller evidence.

## Offline replay

Use the [IndexMap version procedure](../RE-002-node115-indexmap-version-link/README.md#replay)
through the locked build with Rust 1.95.0, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Keep its shell variables. Run once per fresh root.
Select the library C build containing the 2.10.0 source marker to avoid
any stale 2.7.1 objects. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-insert-pairs-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
git show e71dd376b1d38126b8a03d2f9667946e2cb9970a:research/byte-windows.json > "$tmp/map-registry.json"
deps="$tmp/build/$target/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/map-registry.json" "$vd" "$tmp/harness" "$archives" "$deps"
```

The [offline log](offline.log) covers both reruns.
