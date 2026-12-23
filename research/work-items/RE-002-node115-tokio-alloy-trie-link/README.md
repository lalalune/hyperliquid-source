# RE-002 · Linked Alloy genesis and trie sections in node #115

All ten complete FDEs match **8,285 / 8,285 raw bytes** under the observed
Linux x86-64 layout, with no fields excluded. The sole target is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [unplaced storage experiment](../RE-002-node115-tokio-alloy-trie-storage/README.md)
supplies the two compiler inputs and the local alloy-rlp 0.3.16 writer
hypothesis. The released writer still misses 17 bytes after the same link.
The original writer, exact crate revision and build graph remain unresolved.

| FDE start | Compiler section | Equal before link | Linked bytes, all equal | Fields |
| --- | --- | ---: | ---: | ---: |
| `0x1449600` | Filtered genesis entries, Vec from_iter | 1,806 | 1,876 | 22 |
| `0x144a970` | TrieAccount from GenesisAccount | 752 | 806 | 15 |
| `0x144b500` | storage_root_unhashed | 1,777 | 1,848 | 20 |
| `0x144bd00` | HashBuilder drop | 455 | 501 | 13 |
| `0x144bf00` | AddedRemovedKeysTracking drop candidate | 40 | 48 | 2 |
| `0x144bf30` | Option of ProofRetainer drop | 477 | 513 | 9 |
| `0x144c230` | ipnsort | 379 | 392 | 4 |
| `0x144c3c0` | quicksort | 1,705 | 1,753 | 12 |
| `0x144d4c0` | heapsort | 479 | 487 | 2 |
| `0x144d6b0` | Arc drop_slow | 53 | 61 | 2 |
| Total | | 7,923 | 8,285 | 101 |

The before column compares [fresh object bytes](input.bin) directly with
the node. There are 7,881 equal non-field bytes and 42 equal operand bytes.
The [linked result](linked.bin) resolves the other 362. Existing registrations
already had 42 additional bytes at `0x144bd00`. At
`76739584eeff40b991d8b87b1ff6d1e2c15db333`, nine earlier windows gain 249
raw bytes, and the new storage window contributes 1,848. The earlier
candidate for each FDE remains a separate witness.

## Placement and limits

1. [infer.py](infer.py) scans all equal-sized FDEs using only bytes outside
   the compiler's RELA fields. Replacing every candidate field with 00 and
   then ff yields identical address sets. The storage root is unique. For
   repeated compiler bodies the nearest match to that root is a locality
   hypothesis. The three drop bodies also follow one another on 16-byte
   boundaries. The 48-byte drop has 119 candidates, so its concrete type
   cannot be established from code identity. [links.json](links.json)
   retains all candidate sets, linker inputs and raw difference offsets.
2. The four 16-byte constants and two nonzero 32-byte constants each have
   one occurrence aligned to the corresponding merged-pool entry size.
   The unique 32-byte zero entry between the two nonzero 32-byte anchors
   is a pool-layout assumption. The panic descriptor is selected by the
   compiler's keccak-asm source suffix, line and column after dropping the
   crate version from the directory name.
3. Seven [external anchors](anchors.json) record the exact registered
   source identities at `4d2359901cbf9bc531e3f96ab1d620817d71be60`.
   The checker verifies their complete FDEs by digest. It relates the
   probe's jemalloc ABI names to the registered jemalloc entries.
   Internal GOT slots must have unique RELATIVE addends for the selected
   functions. Dynamic imports come from GLOB_DAT and the unwind stub from
   JUMP_SLOT and the PLT. These addresses constrain the link. They give
   no new credit for other code or data.
4. [project.py](project.py) asks GNU as to project the original compiler
   bytes and the 13 PC32, 28 PLT32 and 60 GOTPCREL relocations into an
   isolated object. Internal labels represent the inferred destinations.
   A separate ordering section reserves intervening GOT slots, with zero
   placeholders for unrelated entries and unbound external implementations.
   The checker verifies every projected byte, offset, relocation kind,
   binding and addend. Rust's LLD 22.1.2 applies the relocations without
   relaxation. An independent displacement calculation audits the linked
   fields. No node instruction bytes enter the linker inputs.

The link depends on the target layout. The result covers these ten sections
only. Layout recovery for the complete ELF, proof of the source types and
full dependency equivalence remain open. No full-scope gate changes.

## Offline replay

Use the repository root and the prerequisites in the
[storage packet](../RE-002-node115-tokio-alloy-trie-storage/README.md).
Set `c` to the directory containing its five pinned crates.io archives.
Both build directories and linker outputs must be new. The normal and
shifted link scripts, objects and ELF files remain under the output
directories. No captured binary, probe executable or isolated link is run.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-link
s=research/work-items/RE-002-node115-tokio-alloy-trie-storage
(cd "$p" && sha256sum -c MANIFEST.sha256)
(cd "$s" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/alloy-link.XXXXXXXX")
for k in first second
do
    python3 -B "$s/build.py" --archives "$c" "$out/$k"
    python3 -B "$s/compare.py" "$out/$k"
    python3 -B "$p/check.py" "$out/$k" "$out/$k-link"
done
cmp "$out/first-link/spare/normal" "$out/second-link/spare/normal"
```

[offline.log](offline.log) preserves the two independent checks.
The [release control](stock-linked.bin) yields 1,831 / 1,848 bytes for
storage. Moving all direct destinations and the GOT base by eight bytes
invalidates all 101 fields. Each one-byte shift and each individual
byte flip fails the exact comparison.
