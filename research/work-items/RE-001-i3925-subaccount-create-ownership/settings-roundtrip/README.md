# RE-010 #3925 · Child settings insertion through readback

Vaults cross-module analysis, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference main 853bce259087af3f05931eb596740c5093b72fc5. MIT.

## Reproduce

From root, Python 3.12.3, binutils 2.42 and rustc 1.95.0. Only the
standalone std Rust model runs natively. No Cargo dependencies.

```sh
d=research/work-items/RE-001-i3925-subaccount-create-ownership/settings-roundtrip
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/run.sh" | cmp - "$d/offline.log"
```

## Evidence

[Prior probes](../settings-probes/README.md) stopped before insertion.
[Static replay](check.py) follows the mismatched settings branch from
ELF VA 0x285cc57 to 0x285d01d including 0x285cfab into the entry FDE
[0x26f6360,0x26f67f0). It then calls the reader at 0x3c18260 on that
same memory. [Log](offline.log) retains FDE hashes, creation and entry
bytes, fixture samples and the memcpy relocation. Reader and probe
bytes are in [read](../settings-read/offline.log) and
[probes](../settings-probes/offline.log).

* On a hit 0x26f6505 reads the preceding index, checks length and
  returns rows + 256*index. The caller replaces only the first 128 bytes.
* On a miss with spare capacity, 0x26f652a charges the low control bit
  (ff costs one, 80 costs zero). It tags both control positions and
  stores the previous table count as bucket index. The 224-byte prefix
  gets hash at +224 and child at +232 before a 256-byte copy to the old
  vector end. Offsets 128..196 inclusive are zero except 8 at +136
  and +168. Uninitialized bytes retain synthetic stack fill cd.
* 0x285cfb0 writes marker one and the actor payload. Reading back
  preserves every active field, leaving output padding +108..111 alone.

## Comparison and limits

[Independent Rust](model.rs) predicts the slot by fixture construction
and finds an existing child by linear scan. Two optimized builds agree.
252/252 comparisons passed for lengths 0,1,2,15,16,17,31, seven starts,
empty/deleted tails and first/last hits or misses. Transcript SHA-256
covers each 152-byte input followed by returned index, vector length,
growth left, table count, 80 controls, 64 indices saturated to u8,
all n+1 physical rows and 120 reader bytes. Five instruction mutations
diverged including stride, mirrored tag and final payload displacement.
An exploratory mirror displacement 17 instead of 16 reached an unmodeled
bounds call at 0x3ee63a9, excluded from counts.

Hash outputs are supplied consistently to both helpers. memcpy is modeled.
No growth, panic, persistence, hash equivalence, full compiled comparison,
normalization, registry entry or gate claimed. Next resolve row relocation
on capacity exhaustion, including failure of the doubled allocation.
Base make verify passed. Base make catalogue-check exited 2 with
"Stale catalogue: research/catalogue/byte-coverage.json; run make catalogue".
