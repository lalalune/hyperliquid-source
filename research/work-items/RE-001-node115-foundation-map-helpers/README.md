# RE-001 Collection helpers reached from the integrated L1 map

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus the integrated map changes. This checks the collection calls in the [two entry replays](../RE-001-node115-foundation-map-call-bindings/README.md) and [additional layout replay](../RE-001-node115-foundation-map-layouts/README.md).

## Evidence

The verifier rechecks every parent hash and FDE, reads the signed displacement from each E8 instruction and requires the destination recorded by the parent. These 239 insertion and removal sites reach 227 distinct function starts. The earlier single-object comparisons left the recursive insert logic inline in most rebuilt tree functions. A seven-layout ThinLTO cdylib also missed these insertions. For example the 331-byte tree insertion at `0x3707cd0` calls a separate recursive function at `0x34e5fb0`. The library and executable build here reproduces that separation.

| Unmodified rustc 1.95.0 alloc method | Matched target functions | Unmatched |
| --- | ---: | ---: |
| VecDeque::insert_mut | 111 | 0 |
| B-tree VacantEntry::insert_entry | 111 | 0 |
| B-tree remove_kv | 3 | 2 |

The first layout set recovered 155 direct helpers. The expanded set includes nested maps, pairs of maps and vectors with distinct element widths. On the cleanup paths, the target at `0x51ba0c0` uses a 96-byte stride and the map sentinel. The helpers at `0x37107c0` and `0x4545ad0` scale capacities by 32 for deallocation. The roots exercise both the element layout and whether the compiler outlines a destructor. These are structural probes. Some have the same outer size but different inner allocation layouts.

The 225 matches span 71,550 bytes with 64,672 equal before masking. They cover 237 call sites. The removals at `0x51f4fe0` and `0x51f50f0` remain excluded. The nearest 267-byte witnesses use a different stack displacement for the cleanup argument at offset 247. For each destination the verifier selects the first matching symbol in sorted order within the same method. Several specializations can produce identical code. The [raw records](records.json) retain alternative symbols, unresolved parent calls and operands for the selected witnesses. This establishes compatible machine layouts. Nominal type identities and a unique assignment of every specialization to a single linked program remain open.

There are 1,814 operands in the 225 bodies. The replay checks all 225 panic strings, the full source paths and coordinates of 228 Location records, 127 unwind imports through the PLT, and the destination addresses of 631 GOT references to allocators and error handlers. These fixed addresses are recorded bindings. Their bodies remain outside this comparison. Of 603 further code references, 444 agree on complete bodies outside the compiler's relocation fields. Following matching alloc collection references admits another 231 distinct FDEs, comprising 74 recursive insertions, 75 wrap copies, 79 growth functions and three tracked removals. Their own inner operands remain open. Drop glue is excluded from the second set.

Both levels together cover 391,619 bytes, including 367,488 raw equal and 25,108 in recorded four-byte relocation fields. The comparison uses the selected compiler object's own relocation offsets, types and addends. Local ThinLTO suffixes and Rust hash suffixes are removed only from displayed secondary labels after symbol resolution. The 152 previously uncovered functions add 149,150 bytes to rust-alloc coverage, including 139,126 raw equal. The other 304 are in the file’s `rechecked` list with the existing registry IDs. Listing them as new records caused the earlier B-tree census to flag duplicate claims, including `0x1c66760`. The comparison runs before this split and both lists use offsets into the same rebuilt bytes. This adds zero first-party bytes and leaves full component identity open.

## Reproduce

Use Linux x86-64 rustc 1.95.0 with the locked dependencies cached. The executable retains method addresses for comparison. All comparisons read the captured ELF statically. The linked replay uses tikv-jemallocator 0.6.0 as in the [calendar build](../RE-001-node115-foundation-calendar-parse/README.md). The reconstructed methods are MIT, the Rust sysroot is MIT OR Apache-2.0, and the published allocator packages keep their upstream terms. No allocator implementation is credited here.

```sh
packet=research/work-items/RE-001-node115-foundation-map-helpers
for build in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/helpers-$build"
    cargo +1.95.0 rustc -j4 --bin map-probe --manifest-path "$packet/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    python3 "$packet/verify.py" "$CARGO_TARGET_DIR/release/deps"
done
```

The [offline log](validation.txt) covers two independent builds. The controls change an opcode and redirect two masked operands. The latter still pass byte normalization and fail the data checks.
