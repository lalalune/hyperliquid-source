# RE-012 #3921 · Which iterator feeds outcomeTemplates?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base af2f3f58c4. Linked ELF VAs with exclusive ends. Static analysis
and offline Rust builds only. No captured code ran.

## Evidence

[Query map](../RE-015-node115-info-api-query-map/) arm 52 names
outcomeTemplates. [census.py](census.py) checks the load at 0x297f774
of the 32-byte future's vtable at 0x6442c40, the call at 0x297f790 and
the two relative relocations for drop and poll. The poll at 0x297a8e0
calls 0x29ce780. The two timing paths reach 0x2a588d0 and call the
same collector at 0x2a58c05 and 0x2a58ea5.

The collector calls 0x2ee44b0 before allocating. An absent first
item produces an empty vector with pointer 8. Otherwise the low
dword 2 at the iterator base selects two start/end pairs at +8 and
+24. Shifting byte differences by three and multiplying by the
inverse of 19 counts 152-byte records. The other path takes the
remaining count at +64. The initial capacity is the larger of four
and the saturating successor of this count. The unsigned comparison
at 0x2ee59ce bounds the allocation by floor((2^63 - 1) / 152).
The loop copies a second 72-byte iterator state, checks for the end
sentinel, and calls reserve on a full vector using the updated hint.
Cleanup calls at 0x2ee5b89 and 0x2ee5bab drop one pending pair.
0x2ee5b9c drops the initialized prefix via the vector.

The iterator step switches slices on exhaustion or calls 0x2f07960.
The ring advances by 152 and takes the value at key +24. It clones
the key and accesses the value at +80, +0, +24 and +48. The nested
collection at +48 selects tree cloning at 0x2f0b910 or deque cloning
at 0x2ee1350. These offsets motivate the 128-byte template projection
in [rows.rs](rows.rs). Field names, the inner key and scalar types
and the three-way string variant remain hypotheses.

## Implementation and comparison

The MIT hybrid iterator from RE-012-info-borrow-lend-rows-115 is
specialized to this query. The row layout and lower bound enter the
collector directly. The collector has no separate data references.
Only this Info API specialization receives new credit.

| FDE | Raw equal | Fields | Placed equal |
|---|---:|---:|---:|
| 0x2ee5920..0x2ee5bbe | 626/670 | 13 | 670/670 |
| 0x2f07960..0x2f07b68 | 504/520 | 4 | 520/520 |
| 0x2ee1350..0x2ee16d9 | 854/905 | 13 | 905/905 |
| 0x2ef3770..0x2ef37fe | 130/142 | 3 | 142/142 |
| 0x2ef3680..0x2ef3769 | 217/233 | 4 | 233/233 |

[bodies.bin](bodies.bin) is the collector's unlinked symbol.
[census.json](census.json) retains raw output, ELF bounds, relocations,
placements and gaps. Only one of 42 same-size single-start FDEs matches
outside the collector's four-byte PLT32 and GOTPCREL fields. Placement
uses the target-informed destination or slot minus four minus field VA.
The tree helper also has PC32 references to two checked navigate.rs
locations. All five CFI and LSDA site comparisons agree. One-byte
destination shifts and first-opcode flips fail. A bit flip at every
collector offset survives placement only within the 52 field bytes.
Providing zero as the lower bound gives 448 bytes instead of 670.

The step is 1208 versus 1258 bytes. The pair cleanup is 40 versus 644
and vector cleanup 225 versus 194. The inner tree clone has equal
1289-byte extents but 129 differences outside its fields. These
comparisons do not establish the original nested types. Further helper
calls, linked unwind data, field serialization and component identity
remain open. Next trace the value fields through the response writer
and compare the clone's cleanup with 0x2ee80e0. No gate change.

## Reproduce

Run from the root with cached dependencies and fresh directories.
[build.sh](build.sh) uses the locked field harness, rustc 1.95.0,
optimization level 3, checked overflow, 16 rlib and five ThinLTO
staticlib codegen units. [offline.log](offline.log) records versions
and the matching manifests for both sets of 28 objects.

```sh
set -eu
p=research/work-items/RE-012-info-outcome-templates-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i31E work/i31F; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i31E/rows.sha256 work/i31F/rows.sha256
```
