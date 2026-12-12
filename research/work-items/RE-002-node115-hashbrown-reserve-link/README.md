# RE-002 · hashbrown reserve and rehash

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This packet covers all 26 hashbrown 0.15.2 `RawTable::reserve_rehash` bodies in the [Wave 20 vendored census](../RE-002-node115-wave20-vendored-deps-census/). Source is from its existing locked harness, including indexmap 2.7.1. Comparison is offline and static.

The 26 registered FDEs span 50,890 bytes. The rebuild reproduces the 19 census object sections and all their relocation layouts. Linking the 1,170 fields from independent sources increases raw agreement from 46,216 to 50,890 bytes. Each FDE compares equal without masks. There are zero trials and zero partials. The control that shifts every field by eight changes 1,217 bytes.

## Outside evidence

1. Exclude all 26 complete FDEs before indexing references. Seven copies of the compiler's 28-byte capacity overflow message exist. Look for the same two RIP-relative loads, encoded literal length, and indirect call to the independently identified core panic formatting slot. Require the second load to reference a dynamic RELATIVE descriptor with the hashbrown vendor file and line 35, column 40.
2. The closest qualifying sites on each side of the group at `0x3ec288a` and `0x3ee61dc` and the only qualifying site in the intervening gap at `0x3edc0ce` are in three distinct outside FDEs. All three reference `0x7be711` and `0x647aa48`. Reject each of the six alternate literal placements in all 26 functions. The report stores their displacements.
3. Traverse the entire contiguous run of 33 24-byte location descriptors containing the shared location. Validate path suffixes, lengths and line/column pairs from the compiled sections. The target spells the indexmap vendor directory without a version. No line number correction is needed here. The group gives a unique address for each of 520 location references, even where a descriptor has no other caller.
4. For each of the two source cleanup sections, five complete target FDEs agree on the non-relocation bytes. Predict every field in each candidate using the selected descriptor group, allocator and panic helper evidence. Only `0x3ddd030` and `0x3ddcee0` agree byte for byte. The other eight comparisons differ by 12 or 18 bytes. Also require direct CALL references to both full matches from the outside gap FDE at `0x3edbd80`. These helpers are evidence inputs excluded from the 26 counts.
5. Obtain the 16-byte control-group mask from its unique literal. Resolve the named allocator, unwind and C library references through the earlier import resolver and a unique dynamic memmove GLOB_DAT entry. Resolve panic helper GOT slots using complete FDE shapes, checking the distinct overflow messages for the ambiguous shapes. Require the previously placed 19-byte allocation error wrapper. Emit compiler bytes with signed PC-relative displacements and compare to each registered body and digest only after placement.

The linked archive and its JSON provide the raw bodies, offsets, source identities, per-field destinations and controls. The partial archive is empty. The chosen source symbols identify matching specializations of the public harness. Uniqueness of application types, the original vendor edits, full crate identity and whole-node equivalence remain open.

## Replay

Use Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root and repeat in a separate build directory. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-reserve-link
vd=research/work-items/RE-002-node115-wave20-vendored-deps-census
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked -j1 --release \
  --manifest-path "$vd/harness/Cargo.toml" --target "$target" --target-dir "$tmp/build" \
  -p hl_w20_vd_binb -p hl_w20_vd_bin -p hl_w20_vd_binc -p hl_w20_vd_bing -p hl_w20_vd_binh
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/build/$target/release/deps"
```
