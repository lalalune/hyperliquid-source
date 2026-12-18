# RE-001 #3929 · Outcome-template sub-deployer permission writers

Component dex-registry on Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Both S3 rows had blank attribution and no registered window on 8e5ebcde35.

| ELF .text VA, exclusive end | Sink | Raw equal | Equal outside RELA | CFI rows |
| --- | --- | ---: | ---: | ---: |
| 0x53629d0..0x5362ce3 | Vec | 749/787 | 739/739 | 16 |
| 0x5363610..0x5363852 | FallibleWriter | 531/578 | 522/522 | 16 |

## Evidence

The two [rmp-serde newtype serializers](../RE-002-node115-deps-wave-serde/README.md)
at 0x52f5c40 and 0x52f7840 have eight direct calls to these writers.
[records.json](records.json) lists each caller, instruction and destination.
Both writers have a three-element map or array path. In the named path
0x5363687, 0x53636c9 and 0x5363732 reference `variant`, `user` and
`allowed`. The owned writer stores the same short keys as immediates.
Both pass byte +1 to a five-case enum writer, format 20 bytes at +2
through the hex helper (42-byte buffer, GOT 0x64e4d08 → 0x2eabb50),
then combine byte +0 with the MessagePack false marker 0xc2.

The calls at 0x5362a6c and 0x53636af resolve to 0x4d7cb00 and 0x4d7ca30.
Both match the compiled OutcomeTemplateAction helpers outside their own
13 and 11 relocation fields. The [existing dex-registry comparisons](../RE-001-i3920-dex-registry-serialize-relocations/README.md)
already cover those helpers as Fam33 and a SubDeployerAllow sibling at
0x5362880. The [five-name table evidence](../RE-007-node115-dex-registry-table-data-identity/README.md)
and action strings at 0x91686f support the role inferred in [replies.rs](replies.rs).
The Rust identifiers are inferred.

## Comparison and limits

Two rustc 1.95.0 ThinLTO builds reproduce [objects.bin](objects.bin).
The verifier checks the complete FDE extents, the compiler symbol lengths,
every four-byte PC32, PLT32 or GOTPCREL field (addend -4), target
destinations, key bytes, hex slot and interpreted CFI rows at relative PCs.
No LSDA on either FDE. One-bit mutations at each byte and one truncation
per function reject 1,367 cases. A plain borrowed Vec trial produced 461
bytes instead of 578. Using rmp-serde's to_vec_named retains the fallible
reserve path at 0x53637dc. Only the two writers receive credit. Placement
is checked against observed edges. Linked unwind encoding, transitive
helper and jump-table closure and component identity remain open. Next
trace the action dispatch above the newtype writers. No gate changes.

## Reproduce

Run at repository root on Linux AMD64 with the existing batch 4 lock,
Python 3, pyelftools, Capstone and GNU binutils. No target execution.
Initial capture used --record, then --register and make catalogue.

```sh
set -eu
p=research/work-items/RE-001-node115-outcome-subdeployer-writers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/outcome-a work/outcome-b; do
    python3 -B "$p/replay.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
objdump -d -Mintel --start-address=0x53629d0 --stop-address=0x5362ce3 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5363610 --stop-address=0x5363852 artifacts/node/115/hl-node
```
