# RE-002 · IndexMap typed key lookups

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This is a separate set of 17 [Wave 20](../RE-002-node115-wave20-vendored-deps-census/) lookup windows. It uses the public [2.10.0 source and locked temporary build](../RE-002-node115-indexmap-version-link/) with a new independently written Rust caller. The original archive and metadata are unchanged.

| Result | FDEs | Size | Additional raw equal bytes | Shifted mismatches |
| --- | ---: | ---: | ---: | ---: |
| Complete independent | 15 | 3,110 | 193 | 58 |
| Complete trial | 0 | 0 | 0 | 0 |
| Partial | 2 | 410 | 22 | 6 |

The complete bodies have all 56 relocations placed. The two partials each lack a four-byte find displacement. All comparisons are unmasked. Controls include 83 competing displacements of which 81 fail. The two successes are the missing fields, kept uncredited.

## Evidence

1. Each of the seven unlinked compiler sections can be reproduced by the census harness. The associated 403-byte hash function has zero compatible target FDEs in every case. Preserve that negative. A separate Rust probe passes the raw key bytes to the standard library hasher. With 20-byte keys it reproduces the same seven caller sections, including their field lists, and a 363-byte hash shape found three times in the target. A 16-byte key gives a distinct one-copy shape. The probe lets the compiler choose all layout and instruction details. It establishes compatible layouts only.
2. Remove all 68 measured non-drop IndexMap functions from the outside reference scan. At `0x2b6e6b0`, `0x47177c0` and `0x4ef49e0` verify outside 157-byte entry methods against the probe, checking both destinations against the corresponding compiler shapes. Their calls anchor the hash functions at `0x2b6e540`, `0x4717440` and `0x4ef4560`. Each measured body belongs to exactly one 4 KiB neighborhood of these independent entry witnesses.
3. A unique fixed find shape gives its own address. To separate other copies, decode disjoint caller FDEs and index direct hash calls followed within 96 bytes by a find call without an intervening call. The report preserves 263 pair observations. For the two 300-byte find aliases, frequency alone selects the popular one in three callers. Only `0x4716cc0` is corroborated by four separate outside functions that call both that lookup and the same find alias. Preserve the two failed frequency predictions at `0x47171f0` and `0x4717860`. Both alternate assignments to `0x3ee6af0` satisfy the target comparison. No independent evidence here chooses them.
4. In each group the probe reproduces both get and get_mut with identical unlinked section hashes and different source locations. Use the method order relative to the hash function, supported by outside same-hash callers that load the matching get or get_mut descriptor, or a contiguous get/get_mut/core descriptor sequence tied to the outside entry's find. For two initially ambiguous mutable cases, confirm writes through the returned reference in independent callers. `0x2c20971` calls `0x2b6e750` and its caller saves RAX to RBX and writes through RBX at `0x2c20997`. Four other functions write through the result of `0x4ef4c00`, including `0x5486aeb`. These observations support the mutable signatures in the tested Rust layouts. The initial alternatives, source symbols and final decisions remain in the JSON.
5. Predict the PC-relative fields without reading operands of any of the 17 bodies. Serialize the compiler bytes and compare directly to the registered extents. Four of the complete bodies are consistent with get_mut although the earlier unlinked representative was get. Neither the outside evidence functions nor generic application key and payload identities receive credit. No dependency-wide or whole-node gate changes.

## Replay

Run the [2.10.0 replay](../RE-002-node115-indexmap-version-link/README.md#replay) through its Cargo build. Retain the same environment and directories and repeat both steps in a second build root. The input must contain a single indexmap 2.10.0 artifact. No executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-key-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
deps="$tmp/build/$target/release/deps"
mkdir -p "$tmp/typed"
dfile=$(grep -l 'indexmap-2.10.0/src' "$deps"/indexmap-*.d)
lib="$deps/lib$(basename "$dfile" .d).rlib"
rustc +1.95.0 --edition=2021 --target "$target" -L dependency="$tmp/build/release/deps" \
  --crate-name indexmap_key -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps \
  --extern indexmap="$lib" -L dependency="$deps" --out-dir "$tmp/typed" "$packet/probe.rs"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$deps" "$tmp/typed"
```
