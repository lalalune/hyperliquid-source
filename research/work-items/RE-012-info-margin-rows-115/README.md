# RE-012 #3921 · Nested margin table collection

Component `info-api`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `9d5fb669a923a034a353f869dd020f43ef49c71e`.
All addresses are linked ELF VAs. Static, offline observations only.

## Evidence

Can one Rust build recover the meta table collector, its margin view and
the view's tier collector? The [meta path](../RE-012-info-meta-by-name-115/README.md)
previously ended in a 6-byte forwarder for the outer collector. The
[margin view](../RE-007-i3916-info-margin-table-view/README.md) placed
neither its seven fields nor its 1,341-byte tier candidate. The
[built-in tables trace](../RE-012-i11361-built-in-margin-tables/README.md)
provides an independent consumer. This packet follows the actual calls
from the meta map builder through the nested collection.

| Function | Full FDE | Raw equal | Fields | Placed equal |
|---|---|---:|---:|---:|
| Key and table projection | 0x2eec2d0..0x2eec95b | 1610 | 17 | 1675 |
| Tier projection | 0x2ee67a0..0x2ee6cea | 1277 | 20 | 1354 |

* The call at 0x2eed62e leads to the outer collector. Cursor tag 2
  consumes split deque spans in 72-byte steps. Other tags use
  0x2f07f60 for the first row. The inlined tree continuation uses
  4-byte key and 64-byte value arrays. At 0x2eec33a and 0x2eec787
  the key loads are dwords. Each row stages the value's +8 and +16
  words, a pointer to +24 and the +56 word. Both 0x2eec36d and
  0x2eec7b8 call through RELATIVE slot 0x64e6dc8 to 0x2f138f0.
  The output advances by 56 with the key at zero and view at +8.
* The view copies the description, forms a second cursor from the
  reference at +16 and calls 0x2ee67a0 at 0x2f13a0f. This caller
  supplies **32 bytes** even though only the first 24 are needed by
  the view. The use or meaning of the last word remains unknown.
* The inner cursor uses 40-byte rows or 0x2f07550, with 16-byte output.
  At 0x2ee68ac and 0x2ee68af the first lower bound is an unsigned
  qword and the leverage byte is at value +24. The unsigned conversion
  uses 0x451210 and 0x450170. Both divisions (0x2ee68e6, 0x2ee6bec)
  use the binary64 million at 0x4599a0. The second byte load is at
  0x2ee6bd0. There is no leverage-range validation here.
* Both empty paths store (0,8,0). On the first item, capacity is at
  least four, using a saturating increment of the remaining lower
  bound. The outer count limit is floor((2^63 − 1)/56). Both reserve
  calls target 0x2ef3770. The outer reserve unwind at 0x2eec90e drops
  the pending row then the vector. A later view call unwind at
  0x2eec92f drops only the initialized vector. The view separately
  frees a nonempty string on tier collection failure.

## Implementation and comparison

[rows.rs](rows.rs) adapts MIT tier types, conversion and iterator users
from `src/node115-info-margin-table-view/l/src`. The new iterator
matches on the representation in next and size_hint and wraps that
cursor in Rows. The extra users keep both BTreeMap steps outlined.
[top.rs](top.rs) selects jemalloc through the existing locked query
cleanup build. The inferred types, ordering of field evaluation,
wrapper, nonzero byte invariant and CGU choices are compiler hypotheses.
The auxiliary exports are retained for compilation only.

[census.py](census.py) uses the earlier annotation collector, token
annotations, timed reads and query cleanup packets for ELF parsing and
comparison. It requires complete FDE decoding, whole symbols, raw zero
RELA fields and internal symbol agreement. It applies S − 4 − P to
each PC32, PLT32 or GOTPCREL field in a comparison buffer. Destinations
are target-informed, including GOT addresses. No final masks.
[census.json](census.json) preserves raw and placed bytes, target bytes,
unwind records, symbols, slots, imports, both navigate.rs panic locations,
nine constant references and controls. [bodies.bin](bodies.bin) contains
only unplaced object text for the two projections.

The two selected application-specific projections have zero raw-equal,
two relocation-qualified and zero unmatched bodies. Seven already
registered controls total 1,883/1,987 raw and 1,987 placed with 26 fields.
These are the view, two tree steps, row and vector drops (0x2ee75d0,
0x2ee7810), reserve and finish_grow (0x2ef3680). No additional credit
for those controls. All nine CFI programs and LSDA call-site encodings
agree byte for byte, including absent tables.

Each edge shifted by one and each initial opcode mutation fails.
Replacing the cursor with the prior map adapter leaves 112 differences
after placement at 0x2eec2d0, starting at +433, and restores the short
1,341-byte inner body. Changing the divisor to 100,000 leaves identical
inner object text but fails the pool check. The conversion control
checks ten unsigned inputs including zero, 999999, 1000000, the 32-bit
carry, binary64 rounding and the maximum u64 against direct conversion.

## Reproduce

From repository root with a populated locked Cargo cache. Versions,
hashes and replay output are in [offline.log](offline.log). Both clean
builds produced identical hashes for 33 object files. Initial capture
used --write on the first build. These commands verify existing records
without executing any target or probe.

```bash
set -e
p=research/work-items/RE-012-info-margin-rows-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p"/*.rs
for d in work/i19c work/i19d; do
 test ! -e "$d"
 cargo +1.95.0 build --manifest-path research/work-items/RE-012-info-query-cleanup-115/Cargo.toml --release --offline --locked -j5 --target-dir "$d"
 deps=$d/release/deps
 for mode in rows adapter scale;do
  out=$d/$mode
  mkdir -p "$out"
  src=$p/rows.rs
  case $mode in
   adapter)
    echo "#[path=\"$PWD/src/node115-info-margin-table-view/l/src/l1map.rs\"] mod l1map;" >"$out/rows.rs"
    sed -n '/^use l1map/,$p' "$src" >>"$out/rows.rs"
    src=$out/rows.rs ;;
   scale)
    sed 's/1_000_000\.0/100_000.0/' "$src" >"$out/rows.rs"
    src=$out/rows.rs ;;
  esac
  flags=(--edition=2021 -O -C overflow-checks=yes --out-dir "$out")
  rustc +1.95.0 "${flags[@]}" -C codegen-units=16 --crate-type=rlib "$src"
  rustc +1.95.0 "${flags[@]}" --crate-type=staticlib -C codegen-units=5 -C lto=thin --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" -L dependency="$deps" "$p/top.rs"
  (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
 done
 (cd "$d" && sha256sum {rows,adapter,scale}/top.rows*.o >rows.sha256 && wc -l rows.sha256 && sha256sum rows.sha256)
done
diff work/i19{c,d}/rows.sha256
for d in work/i19c work/i19d; do python3 -B "$p/census.py" "$d"; done
```

## Remaining gaps

The sorting caller and query dispatcher are separate builds. This
comparison leaves allocator and panic bodies, personality and CIE,
global layout, vtables, component denominator and runtime behavior
open. No gate change. Next connect this iterator to the small sort
at 0x2ed9ee0 and compare the complete builder in the same build.
