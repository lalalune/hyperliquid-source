# RE-009 #3910 · Four map and iterator cleanups used by Storage

Static Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Input tree `a0f078a4c5e002326e0258e0bcdb8ca86e56c232`.

The four linked bodies match **952/952 raw bytes**. The prior candidates matched 880/952 with 21 masked fields. All 21 fields are now predicted with zero code masks. These are existing `foundation` registrations. Their IDs, labels, owner tags and prior chains remain unchanged. This grants no new coverage, data registration or component milestone.

| Start | Contract supported by the callers | Owner | Bytes | Prior raw | Fields | FDE | LSDA |
| --- | --- | --- | ---: | ---: | ---: | --- | --- |
| `0x16956d0` | Drop property results | `rust-alloc` | 206 | 194 | 3 | `0xcc4b08` | absent |
| `0x5c40c00` | Clear owned RocksDB column families | `rust-alloc` | 255 | 247 | 4 | `0xfdd7f8` | absent |
| `0x2829d50` | Drop remaining snapshot input rows | `rust-alloc` | 194 | 170 | 6 | `0x114f0d8` | `0x23dfdc` |
| `0x1896930` | Drop outer address-keyed read-precompile map | `rust-core` | 297 | 269 | 8 | `0x108f87c` | `0x1a8610` |

## What the types mean

**Property results.** `src/node115-db/rocksdb-checkpoint/lib.rs` collects `BTreeMap<&str, Option<String>>` inside the shard map. The borrowed lifetime is erased in the binary. The fresh probe uses a static lifetime. A 16-byte key and 24-byte optional string fit the 40-byte property row. The destructor consults the value word at node offset `0xb8 + 24*i`, skips the absent and zero-capacity cases and otherwise releases the allocation. The new body and 958-byte navigator equal the compiler sections `rocks08:56` and `rocks08:45` from `RE-009-i3910-props-link`. The only matching navigator is `0x1695210`. Four other compiled property callers independently identify both helpers. The seven Storage calls include three stack addresses, one field at +8 and three loop cleanup pointers whose next entries are 32 bytes away. This supports the nested property interpretation without claiming an original Rust lifetime or observing the property values at runtime.

**Column families.** `build.sh` takes the actual `ThreadMode`, `SingleThreaded`, `ColumnFamily` and destructor excerpts from the vendored rocksdb 0.21.0 source, retaining its upstream licensing. The only FFI type model is an opaque handle pointer. Both the fresh `BTreeMap<String, ColumnFamily>::clear` and the existing `RE-009-i3910-options-link` emitted clear agree. The implementation empties the root and count, releases strings and calls `rocksdb_column_family_handle_destroy` on one handle per entry. Three callers pass the entry pointer +`0x38`, two use +`0x48` and `0x1697b60` first dereferences the entry pointer before adding `0x48`.

The constructor converts raw handles to owned families. LLVM aliases both 938-byte `dying_next` monomorphs at offset zero of section 16, unit 02. Three target functions match that template. The 346-byte constructor fold has just one match, `0x5c40870`. Its three calls, and both calls from its 133-byte cleanup at `0x5c410b0`, agree on `0x5c40d00`. The same binding applies to clear by the compiler alias. The result does not depend on distance. Three disjoint map drops also agree on the native destroy and deallocator slots.

**Snapshot iterator.** The older generic label mentions L1Map stand-ins. The six actual callers are the two selector conversions and the input fold. Four use `rsp+0x28`. Two reload the iterator pointer saved at `rsp+8`. Their 200-byte rows contain 20 key bytes and a payload beginning at +24. The cleanup walks the remaining rows and releases storage by capacity times 200. The fresh selector uses `([u8; 20], Extended)` with the repository's 168-byte recursive `snapshot::Record` and a trailing word. That is an ownership model. The opaque data and original field names remain unknown.

The unique 143-byte prefix guard at `0x2778e10` shares the exact record-drop symbol with the iterator. Its two disjoint calls select `0x277fc00` among 13 candidates. The 403-byte fold at `0x2702d20` independently calls the hidden iterator twice. The direct iterator-only probe emits a different 194-byte function. Its seven differing bytes omit the adjustment to the inner payload and it fails comparison.

**Archive map.** The `RE-009-i3910-decode-full` compiler capture names `UniqueMap<Address, UniqueMap<ReadPrecompileInput, ReadPrecompileResult>>`. It binds an emitted admission object, function digest, fields and unwind record. The original stand-in section in `RE-001-node115-alt-l1map-ops` supplies the unlinked bytes. Its complete digest, eight relocation positions and kinds, and parsed LSDA agree with the typed capture. Three trailing bytes outside the parsed LSDA are section padding.

The outer cleanup dispatches between a tree and a compact ring with a 56-byte row stride. Three Storage users supply stack temporaries. The checked row cleanup adds `0x3a8` before forwarding its argument. Two matching 696-byte checked row functions share the compiler's exact 430-byte tree and 388-byte slice symbols. Each child has three candidate bodies. Both row copies agree on `0x24812e0` and `0x24af750`. Only `0x18a49a0` also calls the specified map root. This is a typed connection to the existing compiler evidence. The full archive build was not rerun here.

## Replay

Use the repository root, pinned ELF, Python 3.12 and Capstone 5.0.7. The first command uses the saved export. The remaining compiler commands need installed Rust 1.95.0 on Linux x86-64. No Cargo downloads are required.

```sh
p=research/work-items/RE-009-i3910-maps36
python3 -B "$p/verify.py"
bash "$p/build.sh" work/maps36-main
bash "$p/build.sh" work/maps36-negative local
bash "$p/convert.sh" work/maps36-convert
python3 -B "$p/verify.py" --positive work/maps36-main \
    --negative work/maps36-negative --convert work/maps36-convert
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The positive and negative builds used existing Boat 04, one CPU at nice 17, with a 1,024,000 KiB virtual memory limit. The positive run retains post-ThinLTO ET_REL units without native linking. It uses allocator declarations and compiles the unchanged `RE-009-i3910-selector-pair/probe.rs` through that ABI. The local allocator control changes a GOT call into a direct call and produces 207 and 252 bytes. The three-unit control separately builds the original `RE-009-i3910-storage-dec24-snapshot-convert` fixture. The Rust sysroot is MIT OR Apache-2.0. New probe code is MIT. No captured binary or generated probe was executed.

`capture.py` projects compiler data only, excluding resolved addresses and verdicts from earlier records. `verify.py` checks the artifact hash and overwrites all four functions together using `00` and `cc` in separate passes. It removes their FDEs and excludes overlapping peers. `predict.py` requires identical plans from both redactions before comparison. Peer selection checks full extents and all bytes outside the compiler fields, plus unwind when captured. The 81 disjoint observations and all candidates are in `predictions.json`. Signed fields use `S + A - P` with addend −4. The PLT jump slot, GOT RELATIVE records and three matched linked dependency sources establish the import bindings. No native allocator or external implementation is claimed.

`comparison.json` checks the raw linked output, decoded operands, preserved historical results and all 23 direct calls in 17 caller FDEs from `RE-009-i3910-storage-integration/edges.tsv`. The argument evidence records local setup instructions. It assumes control reaches the call through the shown setup. It does not establish every possible incoming machine state. All 18 other admissible peer substitutions, 25 isolated code corruptions and three alternate compiler variants fail their respective checks.

Frame comparison uses `tools/unwind_compare_115.py` for normalized CIE, CFA, range, personality, types and LSDA. Address-dependent personality and LSDA pointers are factored out. Both LSDAs also match directly. The 16-unit snapshot probe has four additional trailing `DW_CFA_nop` bytes. The three-unit converter independently emits identical code and an exact normalized frame. Among supporting peers the constructor fold and its navigator differ by −4 and +4 bytes of trailing CFA padding, respectively. All other frame comparisons are exact. These placements depend on the inferred function identities and the observed sharing of compiler symbols. The original whole-program link, deeper callees and runtime state remain open.
