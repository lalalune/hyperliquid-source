# RE-001 #3929 · Collecting addresses absent from an exclusion tree

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c4898211e5. One rust-alloc dependency window. The info-api
allocation follows the caller in the [seven-component inventory](../RE-001-node115-seven-component-closure/members.tsv).
Can a consuming set filter explain the complete second collector of
the [owner history producer](../RE-008-node115-owner-history-key-difference/)?

## Evidence

S3 row 17023 has empty attribution. The FDE covers ELF VAs
[0x22bd560,0x22bdafd) with LSDA at 0x2096dc. In the FDE at 0x24b7700
the call to 0x451d9a0 at 0x24b7832 builds candidates. At 0x24b7837
the caller takes state+0xf08, places this pointer at iterator+0x48
after two cursors and a count, then calls the collector at 0x24b789f.

At 0x22bd5cd and 0x22bd79d the collector advances via 0x2447f90.
It reads twenty bytes at node+8+20*i and compares against exclusion
keys using memcmp via 0x64dfb50. Equality at 0x22bd677 skips this
candidate. The count at +0xe6 and edges at +0xe8 support a B-tree.
A miss retains the original key. Exhaustion with no survivors zeros
the root and count. One survivor bypasses sorting, 2 through 20 use
0x26c8820 and 21 or more use 0x64e0e80 → 0x152dac0. The first buffer
holds four keys. The destination leaf is 232 bytes.

## Comparison

The independent probe consumes a BTreeSet of 20-byte keys, filtering
against a borrowed set. Two links give the same alloc BTreeSet::from_iter
symbol bytes and .text hash. One normalized-only match, 1,359/1,437 raw
and all 1,357 outside twenty four-byte PLT32 or GOTPCREL calls. census.json
records every offset, symbol, addend and pair of destinations. The checker
resolves memcmp imports, relative GOT slots, direct calls and unwind PLT.
CFI matches excluding placement fields and trailing DW_CFA_nop padding.
Both personality references resolve and all 72 LSDA bytes agree.
Each omitted field breaks comparison. Changing each source byte, each
target displacement or either boundary rejects 1,461 cases. Dropping
the retained vote sort gives a 2,538-byte negative.

Supporting comparisons in this link match outside relocation fields for
dying_next (906/938 raw), insertion sort (234/238) and driftsort_main
(296/326). Reserve is 117 versus 142 and bulk_push is 2,119 versus
2,121. No helper credit. Nested referents, runtime bindings, indirect
callers, protocol types and whole-program identity remain open. No
vtable reference observed in the collector. No gate requested. Next
isolate the two-byte discrepancy in bulk_push at 0x1cdcdb0.

## Reproduce

From repository root with cached locked crates, Rust 1.95.0 (59807616e),
Python 3.12, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-001-node115-owner-exclusion-set
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$p/build.sh")
python3 -B "$p/census.py" "$tmp" >work/owner-exclusion-set.log
diff -u "$p/offline.log" work/owner-exclusion-set.log
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Static only. The [round build](../RE-001-round-22bc500/build.sh)
provides the address type and allocator context. The final links use
four codegen units, ThinLTO, opt-level 3, checked overflow and
--emit-relocs. Probe settings are experimental. To regenerate the
packet use --write on the census command. Initial registration uses
--register followed by make catalogue.
