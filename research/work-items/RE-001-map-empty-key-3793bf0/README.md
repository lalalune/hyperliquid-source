# RE-001 #3906 · Why does 0x3793bf0 inspect at most one byte?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3da19aee975d243b3d81b3a77ea1258209034067. Static analysis of
one complete copied-byte sequence visitor. No gate change.

## Evidence

The E8 at ELF VA 0x3304e13 in the 0x3304870 FDE enters
[0x3793bf0, 0x3793c71). A null cursor or equal endpoints give the
empty result at 0x3793c03. The stores at output offsets 8, 16, 24 and
32 write 0, 1, 0 and 0. A nonempty iterator compares its count at
+16 with UINT64_MAX before loading the first byte. Equality reaches
the panic call at 0x3793c6b. The other edge calls 0x380aa90 at
0x3793c38. Tag 9 branches back to the empty result. Other tags cause
an error copy and a leading result word of 1. There is no back edge
to obtain another byte, allocation or duplicate-key check here.

The tuple error helper references 0x646ad10. The zero drop slot, size
zero, alignment one and relative method pointer at +24 agree with the
compiled tuple visitor. The method at 0x38db600 loads 17 bytes at
0x7a0390, "a tuple of size 2". The helper also references the invalid
type format at 0x44f07a. The caller reaches 0x35efa20 at 0x3304f2f.
Its vtable at 0x6467500 points to 0x36cce90, which loads "a map or a
sequence of tuples" at 0x79dccb. On another branch, 0x330499f calls
0x2f3a020, which calls 0x33b14b0 at 0x2f3a0ee. That decoder references
the no-variants error at 0x43fdff. These edges and strings are checked
by [census.py](census.py).

## Implementation and comparison

The [independent model](rows.rs) uses an enum with no variants as key
and unit as value. This makes the pair uninhabited and zero-sized.
The empty-map representation also occurs in the [JSON study](../RE-001-map-void-3c98000/README.md).
The private types and connection to that particular JSON instance
remain uncertain. [build.sh](build.sh) copies the MIT P06 harness,
guards its size-hint division for zero-sized rows and constructs an
empty deque directly for empty input. In exploratory builds the u8
value model gave 379 bytes. With unit and the size guard alone the
extent was 129 but the two initial stores were reversed, leaving
four mismatches outside the relocation fields.

Two clean locked offline builds with rustc 1.95.0 (59807616e), 16
library codegen units, opt-level 3, overflow checks and ThinLTO yield
identical [source bytes](bodies.bin) and [records](census.json).
One relocation-qualified function, zero raw-identical, 118/129 raw
equal and 117/117 outside the three four-byte fields. The offsets are
73 (PLT32 tuple call), 119 (PC32 overflow location) and 125 (GOTPCREL
panic call), all addend -4. The replay checks destinations, GOT values
and the Serde file suffix and line 1096 column 17. The source and
target CFI agree excluding CIE distance and PC. Neither visitor nor
tuple helper has an LSDA. Every one-byte XOR-1 mutation, truncation
by one and extension by one fail for each compared function.
Synthetic Rust tests reject all 256 singleton binary inputs, a short
payload and invalid tuple arrays. Empty binary and array inputs pass.

## Results and limitations

[Offline results](offline.log) also give 94/94 outside fields at
0x380aa90 and 21/21 at 0x38db600. Neither gets a window. The caller
is 1960 versus 2179 bytes. Other error helpers, runtime dispatch,
full path strings, formatter unwind, CIE, placement and component
identity remain open. Next compare the map and ordinary sequence
arms of 0x3304870 against the empty-key model with both arms inlined.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, GNU binutils 2.42.
Use fresh output directories at repository root. Only the independent
test harness executes. Add --write to census.py to regenerate evidence.

```sh
p=research/work-items/RE-001-map-empty-key-3793bf0
bash "$p/build.sh" i16e
bash "$p/build.sh" i16f
python3 -B "$p/census.py" work/i16e work/i16f
cargo +1.95.0 test --offline --locked --manifest-path work/i16e/harness/Cargo.toml -p p06rows -j4 --target-dir work/i16etest
(cd "$p" && sha256sum -c MANIFEST.sha256)
for va in 3793bf0:3793c71 380aa90:380ab02 38db600:38db619 3304870:33050f3 2f3a020:2f3a204 33b14b0:33b1a35; do
  objdump -d -Mintel --start-address=0x${va%:*} --stop-address=0x${va#*:} artifacts/node/115/hl-node
done
python3 -B "$p/register.py"
make catalogue
```
