# RE-001 #3929 · Selection-key vectors between set builders and asset folds

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7f719da741. Foundation allocation, rust-alloc. ELF VAs.
Can the two equal-length unassigned collectors be attributed to distinct
monomorphizations with different callees?

## Evidence

| Complete .text FDE | Caller site | Map::try_fold | Row stride / asset offset | LSDA |
| --- | --- | --- | --- | --- |
| 0x5b73840..0x5b739b8 | 0x5347d07 | 0x5441060 | 80 / 56 | 0x3f7c80 |
| 0x5b9c710..0x5b9c888 | 0x5345627 | 0x543f990 | 56 / 32 | 0x3fa4b8 |

Each call is at +39 in a 244-byte [set builder](../RE-001-i3917-bridge-selection-sets/README.md).
Both collectors call their fold twice statically. They check for 8
(exhaustion) and 7 (failure) before accepting a 16-byte key, allocate
64 bytes initially, and invoke 0x5963a10 for growth with alignment 8
and size 16. The folds read a u32 from the indicated row offset and
pass it with tables at +0x7c0 and +0x90 to the resolver via slot
0x64e5b38. Tags, field names and Rust types follow the earlier
[asset-key interpretation](../RE-010-node115-asset-key-try-fold/README.md).

## Implementation and comparison

[build.sh](build.sh) recompiles that packet's keys.rs unchanged.
[replay.py](replay.py) follows the first object relocation in each of
eight 376-byte Vec::from_iter symbols to a distinct try_fold. For each
target it requires exactly one of eight full 444-byte callees to match
outside the three relocations, with the right resolver addend 0x46aac00,
drop 0x5630000, resume stub and 24-byte exception table. The two selected
collectors have identical unlinked bytes in distinct sections. Their
relocations at +35 and +218 select different folds. Swapping them fails
in both directions. Each of the two 20-byte collector LSDAs matches.
Each opcode, extent, exception and seven individual field controls fail
as expected.

Two complete new FDEs, zero raw-equal bodies, two relocation-qualified.
353 and 352 of 376 bytes match raw respectively, 348/348 each outside
seven four-byte PLT32/GOTPCREL operands. No duplicate credit for the
two helper bodies (434/444 raw, 432/432 outside fields each), previously
compared callers or any of the six attributed siblings.
[records.json](records.json) records all fields, symbols, hashes and
differences. [offline.log](offline.log) contains the compact results.

## Reproduce

Linux AMD64, rustc 1.95.0 (59807616e), Python 3.12, pyelftools 0.33
and Capstone 5.0.7. The offline genesis lock supplies tikv-jemallocator.
ThinLTO with 16 units and overflow checks. Only saved objects are used,
with no execution of the node or probes.

```sh
set -eu
p=research/work-items/RE-001-node115-selection-key-vectors
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/selection-vec-a work/selection-vec-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
```

Initial capture used --record then --register and make catalogue.
The resolver, error drop, reserve and allocator bodies, complete type
definitions, CFI and integrated placement remain open. No gate change.
Next verify the error variants handled by 0x5630000.
