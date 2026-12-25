# RE-009 #3910 · Directory name registry tree operations

The two existing `foundation / rust-alloc` windows now match **673/673 raw bytes** on Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The previous external-slot link matched 667/673 raw bytes. One four-byte PLT32 field per function was still masked. The high byte happened to agree in each case. The new link predicts all six compiler fields from zero, retaining zero code masks. [The two prior records](prior.json) keep both stages of the earlier evidence. This improves existing dependency matches only. There is no new interval, data row, first-party coverage or component milestone.

| Map operation | Function | External-slot row | Former raw | New raw | Former PLT32 mask | Destination | FDE |
| --- | --- | ---: | ---: | ---: | --- | --- | --- |
| `insert` | `0x153a130` | 732 | 356 / 359 | 359 / 359 | +323 | `0x156e5a0` | `0xcb4f24` |
| `remove` | `0x153aa70` | 733 | 311 / 314 | 314 / 314 | +258 | `0x156eeb0` | `0xcb50a4` |

## Prediction and comparison

The [std-only probe](sets.rs) takes function pointers to set and map operations for `String`, `Vec<u8>` and `PathBuf`. The allocator is a declaration-only [ABI model](adapter.rs). [The build](build.sh) uses Linux rustc 1.95.0, six codegen units, ThinLTO, overflow checks and ordinary optimizations. The linker callback keeps post-ThinLTO relocatable objects. No executable is produced. The two offline jobs ran separately on existing Boat packs 04 and 08 at nice 17 with one CPU and a 1,024,000 KiB virtual-memory limit. [build.log](build.log) and [negative.log](negative.log) bind the compiler, sources, sysroot and object hashes. [capture.py](capture.py) exports the selected complete symbols, sections, RELA, unwind and entry data to [compiler.json](compiler.json). It also checks previously linked unmasked allocator sources selected by [the options packet](../RE-009-i3910-options-link/peers.json).

[verify.py](verify.py) authenticates the complete ELF. It overwrites both functions together with `00` and again with `cc`, removes both FDEs from the search and rejects overlapping peers. [predict.py](predict.py) uses the emitted symbols to find each direct entry method and a second hop. Each search takes every remaining FDE of the emitted length and requires every byte outside the compiler fields, plus the complete parsed frame. Neither historical root displacement nor linked helper operand selects these candidates. Both passes have the same [plan](predictions.json). The two root addresses and extents were already known. This is a check on operand prediction given those ranges.

| Supporting Rust method | Bytes | Equal-size FDEs | Unique start | FDE | LSDA |
| --- | ---: | ---: | --- | --- | --- |
| `VacantEntry::insert_entry` | 348 | 84 | `0x156e5a0` | `0x10523dc` | `0x17ae40` |
| `OccupiedEntry::remove_kv` | 224 | 258 | `0x156eeb0` | `0x1052548` | `0x17af2c` |
| `insert_recursing` | 2,754 | 2 | `0x1491d20` | `0x1045838` | `0x171b74` |
| `remove_kv_tracking` | 653 | 61 | `0x149dfc0` | `0xcabd28` | None |

Only after finding all four unique peers does the predictor check the disjoint calls at entry offsets +88 and +35 against the two deeper symbols. Both map comparisons at +128 use the sole `memcmp` GLOB_DAT in the GOT at `0x64dfb50`. Releases at +241 and +286 use `0x64df4a0`. Its RELATIVE addend `0x635de30` independently matches the complete linked `_rjem_sdallocx` source. All six fields use signed `S + A - P` with `A = -4`.

After prediction [comparison.json](comparison.json) checks every [linked byte](placed.bin), instruction boundaries, actual operand destinations and the full historical chain back to Wave 3 rows 50 and 51. The four helper links also match all their bytes and 62 operand positions against earlier RE-002 evidence. The two entry methods additionally supply two assertion literals and three exact compiler `Location` objects with relocated path pointers. Those corroborating checks grant no independent credit for deeper operands. The verifier uses `tools/unwind_compare_115.py` to factor out address-dependent personality and LSDA references. Range, CIE, complete CFA including padding, personality, types and LSDA content agree for all six FDEs. Neither map operation has an LSDA. All three nonempty supporting LSDAs also match directly.

## What the Rust types establish

The exported `BTreeSet<String>` wrapper calls the exact `BTreeMap<String, SetValZST>` insertion symbol and flips its return bit. A successful vacant insertion clears EAX, while an ordinary collision returns AL one. The set removal wrapper tail-jumps to the map method, which returns one on a successful removal and zero on a miss. The occupied path releases the removed key’s allocation when capacity is nonzero. The caller independently disposes of the temporary search key.

Three other families agree in all four unlinked sections, relocation geometry and frames. They use `String` with unit values and `Vec<u8>` with either zero-sized value. The binary alone cannot distinguish these nominal types. The independently reconstructed `src/node115-base/src/registration/token.rs` builds `format!("{group}::{name}")`. The formatter and string Display adapters below support the formatted `String` interpretation for these callers. They cannot rule out a representation-preserving conversion. Both `PathBuf` variants fail on the two operations at 240 and 124 bytes despite matching unlinked entry bodies. The earlier [mallocx-only model](../RE-009-i3910-maps36/adapter.rs) retains both map bodies and the removal helper yet emits only 250 bytes for vacant insertion. Calling `_rjem_malloc` when the flags are zero recovers 348. This is a compiler compatibility result with no conclusion about allocator package version or runtime behavior.

## Storage call paths

[callsites.py](callsites.py) rechecks 146 instructions in ten caller FDEs, 11 register uses with a single reaching producer, three diagnostics and four exception landings. It also verifies the complete prior links of [format_inner](../RE-009-i3910-format35/), the `&str` adapter at `0x15ebba0` and the `String` adapter at `0x155c6e0`. The earlier [argument and lifetime study](../RE-009-i3910-arguments-link/) supplies construction-copy details. The new checks follow the concrete map calls under the following conditions.

* On reaching `0x1696370` the constructor calls strict registration through `0x64e11e0 → 0x1560e30` with `OwnedDbDir` of length ten and the original path pointer and length. The claim uses the tree at `0x64ffe68` behind the byte at `0x64ffe60`. Call `0x1560ec7` consumes the formatter output at `rsp+0x50`. A duplicate takes the guard release at `0x1560f11` before the line 12 diagnostic in `base/src/singleton_set.rs`. Success writes the name at +0, group at +24 and a zero flag at +40.
* The separate retry routine at `0x1560ab0` uses the same tree, both times with formatter output at `rsp+0x70`. On collision at `0x1560b5a` it releases the lock, calls the suffix producer, formats the underscore suffix and reacquires the lock for `0x1560c2d`. Only that retry can write a one flag. A second collision leads to the line 34 diagnostic. The directory constructor calls the strict entry directly.
* The loop at `0x2433df0` loads R15 through `0x64e2100 → 0x1697d00`. The strong decrement at `0x2433e4f` takes the nonzero edge to the next iteration. Zero falls through to `call r15` with the address of the Arc pointer. The allocation-failure landing at `0x16966f5` instead passes a stack value to `0x1696780`. Both release the registration at object offset +40 through `0x64e10a0 → 0x1570bf0`. That same slot occurs in the two cleanup helpers reached if forcing the Once unwinds. An exception from strict registration itself lands at `0x169670a`.
* Release reconstructs the key using the same `c0 02 3a 3a c0 00` template at `0x440f12`. `0x1570c60` passes the search string at `rsp+8` and the same tree to removal. A miss selects the line 46 diagnostic.

The register check follows ordinary in-function control flow assuming SysV preservation of nonvolatile registers across returning calls. Unwind landings use separate LSDA checks. The evidence concerns these specific paths. It leaves other users, unusual machine states, synchronization at runtime, suffix values, dynamic library behavior and a unified process link open.

## Offline replay

From the repository root, with the pinned artifact and Capstone installed, run

```sh
p=research/work-items/RE-009-i3910-treemap37
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To recreate both sets of compiler units on Linux with the installed target toolchain, run

```sh
p=research/work-items/RE-009-i3910-treemap37
w=work/treemap37-rebuild
bash "$p/build.sh" "$w/positive" positive
bash "$p/build.sh" "$w/negative" negative
python3 -B "$p/verify.py" --objects "$w/positive/objects" --negative "$w/negative/objects"
```

[Fresh-object](fresh.log) and [saved-object](offline.log) comparisons agree. Replacing each of the six destinations independently with a wrong helper or slot fails. So do six individual field corruptions and two non-field flips. The captured node and generated code were never executed. New probe code is MIT. Sysroot material retains the [Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
