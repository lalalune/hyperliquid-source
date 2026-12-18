# RE-001 #3906 · Which book owns the 112-byte JSON row at 0x279c540?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis from 6c7e8e3fb0 and the adjacent
[validator report harness](../RE-001-foundation-report-json/).
The [owner table](../RE-001-node115-foundation-owner-evidence/functions.tsv)
assigns both duplicate-key visitors to foundation. Only the spot
visitor is proposed for registration.

## Observations

Addresses are ELF VAs. The [spot book chain](../RE-001-node115-spot-orders-27f5810/)
reaches 0x1f18c40, whose call at 0x1f194c4 reaches 0x2d63b70.
That dispatcher calls the JSON array reader at 0x2d63c61 and the
object reader at 0x2d63da5. The latter reaches the complete FDE
[0x279c540, 0x279c87a). The multiply at 0x279c5b5 scales by 112.
The key call at 0x279c644 reaches 0x285f6c0. A duplicate loads
13 bytes at 0x5f7454. The error loop calls 0x22fae90 at 0x279c75d.
That drop passes row+88 to 0x24722c0, scales the capacity at +24 by
eight and tests the map at +56 whose small rows are 224 bytes each.

The call at 0x279c67b reaches [0x1dbd810, 0x1dbd90a). The calls at
0x1dbd8a6 and 0x1dbd8de then reach 0x1f3ff10 and 0x2399cf0.
The conversion tests the word at input+64 against 0x8000000000000001.
One branch calls 0x242dd70 on input+32. The other reaches 0x2cfcad0.
The stores at 0x2399db9..0x2399def copy a 24-byte tail and two
32-byte regions to the 88-byte value.

[paths.py](paths.py) checks the compiled visitor's call symbol,
then locates the structure call separately in each value seed.
The seeds differ, 356 vs 250 bytes, with the call displacement at
+0x9c vs +0x97. The structure reader [0x1f3ff10, 0x1f41bf9) has
7,034/7,401 raw bytes equal and 7,009/7,009 outside its 98 fields.
CFI instructions and 272 LSDA bytes agree. Its four field literals
are b, r, U and u. The method at vtable 0x6426410 + 24 resolves to
0x2420530 and agrees outside its one string reference to
`struct UserStateSerde` at 0x5ed348. The other 7,401-byte reader
0x1ea4410 passes the mask but its option call reaches 0x22a2b50
instead of 0x22a8540. They lead to different order dispatchers.
No seed, structure reader or helper receives credit.

## Inference and controls

[stage.py](stage.py) models the order-key set, reduce-only queue and
two wire maps using the [four-field model](../RE-002-node115-vendored-p16-json-readers/src/structs.rs).
The conversion prefers the optional map, otherwise lifting trigger
orders into the combined representation. This is a hypothesis about
layout and control flow. The conversion itself is unverified.
The earlier two-set, two-map model produced a 136-byte row and a
788-byte visitor. With a 112-byte row and the conversion out of
line, keeping an independent value reader and by-value tree walk
gave the right length but 227 differing bytes outside fields. Its
cleanup used the value at stack+192 instead of the row at stack+168.
The paired context in stage.py yields the latter.

Two builds agree on all 16 saved library objects. One complete
relocation-qualified visitor, zero raw-identical bodies. 757/826
bytes agree raw and 754/754 outside 18 four-byte PC32, PLT32 and
GOTPCREL fields with addend -4. The CFI instructions and 64-byte
LSDA agree. [census.py](census.py) pins all targets and GOT
pointees and checks the unwind PLT slot. It rejects a redirected
edge that survives masking, a one-byte shift, length plus or minus
one and all 6,608 single-bit changes. Only 0x27b1410 also passes
the mask. Its seed, growth slot, builder and four cleanup sites
differ. The growth slots still resolve to the same function.
This twin is excluded.

## Reproduction

Linux x86-64, rustc 1.95.0, Python 3.12.3, pyelftools 0.33 and
GNU binutils. Start at repository root with fresh paths. Preserve
the source path for object hashes. The first build supplies locked
dependencies. Each subsequent build compiles both harness crates
in a separate output directory. No target or probe runs.

```sh
set -eu
d=research/work-items/RE-001-foundation-book-json
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/rows15
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path work/rows15/Cargo.toml --target-dir work/rows15a
python3 -B "$d/stage.py" work/s23e
for i in e f; do taskset -c 0-4 bash "$d/build.sh" "$i" work/rows15a; done
python3 -B "$d/census.py" work/book23-obj-e work/book23-obj-f >work/book23.log
cmp work/book23.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
for pair in '279c540 279c87a' '22fae90 22faf5c' '2399cf0 2399e2d'; do
  set -- $pair
  objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
```

Append --write to census.py to regenerate census.json and bodies.bin.
Register using `python3 -B "$d/register.py"` and `make catalogue`.

## Remaining gaps

[offline.log](offline.log) preserves the operand, symbol, helper
and mismatch records. Masking does not reproduce the link. The
builder at 0x2da4720 differs despite equal 539-byte lengths. The
cleanup at 0x27758d0 is 204 vs 209 bytes. Other reader operands, allocation and panic implementations, deeper
vtables, personality, complete type identity and the whole ELF
remain open. No gate change. Next isolate the extra 120-byte
temporary copy preceding the conversion in the compiled seed.
