# RE-009 #11359 · ABCI restart container key rejection bodies

Storage / ABCI, Linux x86-64 node #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 52438bae1a3d80593f6c297d173aea6f4a875a08. Static ELF VAs.

## Evidence

The previous exchange-identifiers probe exercised string and byte keys.
Three more edges in the same restart decoder now have complete compiled
Rust comparisons. offline.log gives FDEs, calls, disassembly, source
symbols, raw bytes, hashes and saved object relocation records.

| Call | Target start | serde_core default Visitor | Unexpected | Raw / bytes |
|---|---|---|---|---|
| 0x1b45291 | 0x22af980 | visit_map | 11 | 86/105 |
| 0x1b456a8 | 0x22b05d0 | visit_seq | 10 | 86/105 |
| 0x1b4580d | 0x22ae730 | visit_newtype_struct | 9 | 86/105 |

Each ignores the supplied access object in RSI, builds formatting
arguments and calls 0x18be120 with template 0x44f07a. Normal return
writes tag 6 at 0x18be19d. No child read inside any visitor. The
Expected vtable at 0x642c898 resolves via +24 to 0x22f5860 which
forwards 16 bytes at 0x454c20. Both the template and field identifier
match source data. The Unexpected slot resolves to 0x5c4f380.

## Reproduce

From repository root with make fde-index populated, Python 3.12.3,
Capstone 5.0.7, binutils 2.42, rustc and Cargo 1.95.0. build.sh uses
the sibling ignored-scalars lock offline and exchange-identifiers/keys.rs
with -O and saved codegen units. Only local compilation and static reads.

~~~sh
p=research/work-items/RE-009-node115-i11359-a/container-key-visitors
for i in a b; do
  bash "$p/build.sh" "$i"
  python3 -B "$p/compare.py" work/i11359-containers$i/map >work/keylog$i
  cmp work/keylog$i "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Both builds agree. Three complete FDEs, zero raw-equal bodies, three
normalized only, zero unmatched. 258/315 raw, 315/315 after masking
four bytes each at offsets 26, 48, 70, 82 and 92 per object relocations
for Expected vtable, Unexpected GOT, Display adapter, template and custom
error call. Mutating the variant byte fails all three comparisons.
The source any_inner has two sequence calls. Both bodies agree after
relocation with identical destinations. Count the earlier call once.

## Limits

Controller candidates for dependency-tagged comparison only (serde_core,
storage). No registry edits or gate. The Expected formatter differs
(25 target vs 21 source bytes), and Display, Unexpected, custom error,
dynamic writer and allocator code identity remain open. No target execution,
native snapshot application, certificate or recorded-root result.
Next determine cursor and depth changes around the three caller edges.
