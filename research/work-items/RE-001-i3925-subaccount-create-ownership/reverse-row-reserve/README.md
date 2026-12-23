# RE-010 #3925 · Reverse ownership when both arrays are full

Vaults, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 81aed7064a29f9fb6f5064bd2fd59ae187f68e38. MIT. Static only.

## Reproduce

Repository root, Python 3.12.3, GNU binutils 2.42, rustc 1.95.0
(59807616e), standalone std Rust with no Cargo dependencies.

```sh
set -eo pipefail
p=research/work-items/RE-001-i3925-subaccount-create-ownership
d=$p/reverse-row-reserve
for item in reverse-insert reverse-readback reverse-growth reverse-row-reserve; do
 (cd "$p/$item" && sha256sum -c MANIFEST.sha256)
done
tmp=$(mktemp -d)
rustc --edition=2021 -O "$p/reverse-growth/grow.rs" -o "$tmp/grow"
for i in 1 2; do rustc --edition=2021 -O "$d/reserve.rs" -o "$tmp/reserve$i"; done
cmp "$tmp/reserve1" "$tmp/reserve2"
python3 -B "$d/reserve.py" "$tmp/reserve1" "$tmp/grow" | cmp - "$d/offline.log"
bash "$d/dump.sh" | cmp - "$d/raw.txt"
```

## Evidence

reverse-growth left spare row space. Here row capacity equals length
at 3, 7, 14 or 28 rows. The same interpreted creation call reaches
0x3ecea27 after publishing the new bucket at 0x3ecea1f. With
space for several more index entries the first request at 0x3ecea7b
targets remaining growth plus item count as total row capacity.
The arguments include alignment 8 and element size 48. On success
0x43bd8f6..0x43bd8fd publishes pointer and capacity and returns
0x8000000000000001. Otherwise the caller retries at 0x3eceab5
with just one additional row. Both direct helpers use 0x43bd550
and reach the same relative relocation 0x64df588 to 0x635a7a0
for these inputs. raw.txt retains all three FDE disassemblies at ELF
VAs and selected relocations. See reverse-insert/raw.txt for caller
bytes. FDE extents and digests precede results in offline.log.

## Comparison and limits

reserve.rs independently predicts requested byte sizes, capacity,
row count and index count under synthetic allocator outcomes.
grow.rs supplies the entire expected index. reserve.py interprets
the new helper paths with the sibling growth hooks and a resize
hook that returns null or moves the rows and poisons their old
storage. No captured execution. No target byte normalization or
compiled identity claim. Log fields are initial buckets, forced
failures, requests, stop VA, 72 descriptor bytes and index SHA-256.
Reader lines give key, candidate indices, status and output bytes.

* 12/12 transitions matched. For 28 rows, the first request is
  2688 bytes (56 rows), the fallback 1392 (29 rows).
* 120/120 paired reader queries pass across eight moves, including
  eight misses. The check covers all prior owners and the new owner.
* Four double failures stop before the error call at 0x43bd77a with
  alignment 8 and the second byte count. The new index is already
  present while the old rows, length, capacity and result buffer
  remain intact. No persistence or rollback inference.
* Three mutations to stride, retry count and capacity store fail
  their designated comparisons.

No registration or gate. Allocator internals, real hashes and failure
handling beyond the stop remain open. Next isolate 0x3ee2c92 for
tombstone reclamation without replacing the index allocation.
