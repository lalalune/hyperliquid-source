# RE-012 #3921 Info API singleton removal merge checks

Component info-api, shared rust-alloc. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 20390ce0a5021e65beb65e90302fef720cf5ccb7.

## Reproduce

Repository root, Python 3.12.3, binutils 2.42, rustc 1.95.0.
Reuse the sibling-transfer build directories or prepare both as below.
Static ELF reads and offline compilation only.

```sh
set -eo pipefail
d=research/work-items/RE-001-node115-role-cache-freshness
for i in 1 2; do bash "$d/info-api-role-teardown/build.sh" work/midec25$i; done
q=$d/info-api-role-merge-guards
python3 -B "$q/check.py" work/midec25{1,2} | cmp - "$q/offline.log"
sha256sum -c "$q/MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Test results: both previous root and sibling replays and manifests passed.
make verify passed. Baseline make catalogue-check failed on stale
research/catalogue/byte-coverage.json.
Runtime logs: offline.log includes exact VA edges, ELF relocations, raw
data and mutation outcomes. Text file offsets subtract 4096, rodata
uses VA, data.rel.ro subtracts 8192.
Proof of change: previous sibling proof stopped at redistribution.
The same guard callback reaches the leaf FDE 0x149d550..0x149dfb2
through both calls in 0x149dfc0. At 0x149d679 unsigned above takes
the edge diagnostic. At 0x149d9fd unsigned below or equal skips it.
The combined length plus separator at 0x149d692 must stay below 12.
Both assertion paths converge on the indirect call at 0x149df88.
Two zero branches instead reach 0x149df5a.

## Implementation and comparison

Reuse the independent singleton-remove unique.rs BTreeSet probe,
opt2, one codegen unit, and the locked allocator described above.
Its 1885-byte leaf calls a separate 933-byte merge helper. Neither is
an aligned full-body comparison. The two compiler assertions there
and the empty internal node diagnostic in the leaf each agree on
literal, node.rs location including pointer relocation, argument
and panic slot. The latter passes 123 for 61 bytes, consistent with
tagged length. Its 25-byte setup and call match 13 raw and 25 placed
with two PC32 and one GOTPCREL fields, no masks.

## Results and limitations

Controller candidates for uncovered shared alloc rodata on this base,
245/245 raw bytes in both builds, no normalization.

| VA | Length | Compiler diagnostic |
| --- | ---: | --- |
| 0x45c19a | 142 | tracked left or right child edge |
| 0x45c228 | 42 | merged capacity |
| 0x45c003 | 61 | empty internal node |

Every low-bit mutation and shifted start failed. No new text or
location credit, panic body identity, runtime reachability or gate
claimed. Next test ThinLTO for the complete inlined merge and moves.
