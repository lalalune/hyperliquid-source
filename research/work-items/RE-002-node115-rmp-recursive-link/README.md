# RE-002 · Recursive MessagePack dispatch and numeric helpers

These [seven complete FDEs](linked-code.bin) match all 6,874 bytes in Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The original unplaced source bodies match 6,602 bytes. The [prior switches](../RE-002-node115-rmp-tables-link/) and [partial shared-field placements](../RE-002-node115-rmp-inner-shared-link/) bring that to 6,846. The final seven four-byte fields close the remaining 28 bytes. Count the seven original windows just once.

| Function | Starts | Bytes |
| --- | --- | ---: |
| any_num | `14b9940`, `14ba530`, `349b3f0`, `4c288e0` | 2,215 |
| any_inner | `19ccaf0`, `31d5e50`, `4a47c50` | 4,659 |

The [replay](rebuild.py) chooses all four numeric functions with just one field beyond their earlier switch references and all three recursive dispatchers with a single pending field in the shared-field packet. It checks the same original Rust 1.95.0 any-inner and JSON source section hashes, complete target FDE extents, lock hashes and saved compiler switch tables. The outside-reference search excludes the four numeric helpers and all 867 dispatchers. The nearest independent instruction-boundary LEA to a verified short-read descriptor supplies each remaining numeric field.

Each recursive function calls its own text section three times. Its distinct unresolved GOT reference names an any_num instantiation. The compiled 218-byte implementation has a single matching complete FDE outside relocation fields and a single dynamic GOT slot at `64dff68`. The separately compiled JSON instantiation of the same helper has a different Rust hash suffix but an identical original section hash. That complete helper also matches here. The [report](linked-comparison.json) includes the destinations, independent witnesses and controls.

The 38 PC32, 21 GOTPCREL and nine PLT32 fields are included in the final unmasked comparison. Shifting destinations by eight bytes rejects every field with 70 unequal bytes. The remaining 864 any_inner FDEs in the earlier partial packet retain unresolved fields.

## Offline replay

Follow the [shared-field packet](../RE-002-node115-rmp-inner-shared-link/README.md#offline-replay) through its comparison. Keep its target directory and shell variables.

```sh
packet=$r-rmp-recursive-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/target/$target/release/deps"
```

Two independent builds reproduced these hashes.

```text
d2ff3a7ed79cbdcdd93a1c2fb1ac53753d995400676158793f04c3761d258f16  linked-code.bin
4e7f4ebf172b86ab8232063832d75deed3bb0deb8b15500320d48fa4faf2cc65  linked-comparison.json
```
