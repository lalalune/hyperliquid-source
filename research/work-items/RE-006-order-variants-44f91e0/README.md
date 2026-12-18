# RE-006 #3915 · OrderDescription and UntriggeredOrder writers

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d5b0cb6e8f plus orders.py in RE-006-open-orders-1a90990.
Can the existing RE-004 Rust writers reproduce both the branch destinations
and the MessagePack keys in every registered orderbook copy?

## Observations

These are ELF VAs. Each column of bind.txt after the size and first RELA
offset gives the target address of that symbol for one copy in the listed
order. ROWS in compare.py includes the enclosing caller FDE starts. The
offline.log caller lines report the exact call sites, half-open text
extents and corresponding object symbols. Each listed caller contains
one rel32 call to that copy at the indicated offset.

| Inferred writer | Bytes each | FDE starts in binding order | Caller offset |
|---|---:|---|---:|
| UntriggeredOrder, fallible |225| 0x23fb1d0 0x23fb8c0 0x38d05a0 0x38d0690 | +0x3b8 |
| UntriggeredOrder, vector |496| 0x23fafe0 0x23fb9b0 0x38d0780 0x38d1b30 | +0x138 |
| OrderDescription field, fallible |505| 0x44fb490 0x520b570 | +0x223 |
| OrderDescription field, vector |2183| 0x44f91e0 0x520a860 | +0x248 |

The first eight compare the dword at RSI with 2. The fall-through arm
uses s and the unequal arm uses t. The vector fast paths store 81 a1
then 73 or 74 in hex. This agrees with Trigger and TrailingStop in
harness/l/src/lib.rs. The compared value is an implementation detail
of this build. It does not specify an external numeric discriminant.

This distinction matters because the UntriggeredOrder declaration in
RE-008-alt-exchange-book-records/harness/l/src/book.rs gives the opposite
names to s and t. The writer paths distinguish the payloads independently.
After each s key, the payload writer addresses sl and tp with length two.
After each t key the fallible writer addresses Px and Pct with lengths
two and three. Its vector counterpart stores 0x7850, or 0x6350 followed
in memory by 0x74. These constants are little endian. See all sixteen
payload edges and their label or store lines in offline.log. This supports
s for Trigger and t for TrailingStop on these output paths. The separate
decoder and whether it accepts aliases remain outside this comparison.

The fallible tables at 0x7d02d4 and 0x91e2c4 and vector tables at
0x7d02a8 and 0x91e298 each contain eleven signed offsets relative to
their own table start. Each object table is initially zero with eleven
PC32 relocations to the corresponding text section. For cell i at byte
offset 4i the arm offset is addend minus 4i. All 44 computed cells agree.
Reading the RIP-relative literals or immediate byte stores at those
destinations gives l m T t S s v d b w z in order. The vector w arm alone
starts its key with 81 a1 before 77, consistent with a map carrying a
TwapId. The d variant and enclosing description field share a spelling.
The checks in check_keys examine static fast paths, without modeling
allocation failure or executing the encoder.

## Reproduce

From the repository root on Linux x86-64, using the locked dependency
cache, rustc 1.95.0, GNU c++filt, pyelftools 0.33 and Capstone 5.0.7.
Use two fresh target directories. Only local harnesses are compiled.

```sh
set -eu
p=research/work-items/RE-006-order-variants-44f91e0
q=research/work-items/RE-004-node115-order-record-writers
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
  export CARGO_TARGET_DIR="$PWD/work/order-writer-$i"
  export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
  (cd "$q/harness" && cargo +1.95.0 build -j 5 --release --offline --locked)
  python3 -B "$q/writers.py" --verify --rebuild "$CARGO_TARGET_DIR/release/deps"
done
python3 -B "$q/writers.py" --near "$CARGO_TARGET_DIR/release/deps"
python3 -B "$p/compare.py" work/order-writer-a work/order-writer-b >work/variants.log
cmp "$p/offline.log" work/variants.log
python3 -B -m unittest tests.test_assets_order_record_writers_115
```

For regeneration append --generate to the compare.py command. To register
use --register instead, followed by make catalogue. This invokes the
existing orderbook registrar and replaces the same twelve IDs, retaining
the earlier candidates. No other component or additional range is claimed.

## Comparison and limits

All 16 pairs of linked post-ThinLTO object files agree byte for byte.
Four distinct unplaced Rust bodies cover twelve disjoint FDEs. The census
hashes, symbol names and complete relocation lists are checked first.
The previous raw comparison has 7711 equal bytes of 8260. All differences
are confined to 156 four-byte PC32 or PLT32 fields. For each symbol use
its target-assisted first binding throughout the function, encoding
S + A - P with A = -4. The resulting bodies.bin agrees on 8260 bytes
without masks. windows.json records the per-copy metrics. The replay
also compares 30 literal bindings, full CIE bytes and each FDE after
placement of the CIE pointer and initial PC. These twelve frames have
no LSDA. Negative checks include each single-byte position, short and
long extents, each displacement shifted by eight, every table cell,
reversed arm keys and changed FDE range.

These comparisons depend on the observed link layout. Market identity
is ambiguous where the same object serves multiple copies. Of 38 helper
bindings counting repetitions, 24 have differing lengths and the other
14 agree outside their own relocation fields. No helper receives credit.
In particular the vector edge to 0x2d38310 uses a 1097-byte object versus
1231 bytes. The separate RE-004 --near candidate of length 1231 still
compares with 1 and jumps on inequality where the target compares with
0 and jumps on equality at +0x81/+0x86 and +0xdc/+0xe1. A similar gap
remains at 0x260dfe0. Next isolate the serializer configuration responsible
for those two branch pairs. Transitive calls, data and vtables beyond
these edges, full link layout, component identity and whole-ELF equality
remain open. No gate requested.
