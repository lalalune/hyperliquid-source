# RE-004 #3913 fees | UserState byte-sequence visitor at 0x2f92520

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis and independent Rust on base ab001cbd19294e526a87c22f5187ceb3c7428ea6.
One first-party derived visitor. No gate change.

## Evidence

The MessagePack reader at ELF VA 0x329f6a0 calls this visitor at 0x32a0a09.
It is the only indexed direct caller found. FDE 0x11c2c04 covers
[0x2f92520,0x2f92cdb). The compiled STT_FUNC covers 1,979 bytes too.
The prologue reserves 0x278 bytes. Calls at 0x2f9266c, 0x2f92724 and
0x2f927b4 reach the option error handlers for Date, User and UserFeeState.
The two map calls at 0x2f929a2 and 0x2f92aa5 reach 0x3602c70 and 0x35ff700.
Those handlers reference Expected tables 0x6466240 and 0x6466600. Their
+24 slots share 0x36cce90, whose 29-byte text at 0x79dccb corrects the
earlier model's shorter "a map". The three option tables instead point
to 0x38db660 and "option". The verifier checks all five dynamic entries,
formatter bodies and literals. Type and field names are inferred from
the earlier user-pair and user-outer models and compiled edges.

## Implementation and comparison

The prior user-outer object measures 1,843 bytes and agrees with the
negative retained in user-record. context.rs exposes tree iterator and
drop functions in the model crate. This changes ThinLTO inlining, including
the inline map teardown calling dying_next at 0x2f92c96. These function
addresses supply compilation context only. They do not recover source
crate boundaries. Tests exercise empty and nonempty byte sequences,
invalid map input, defaults, duplicate fields and truncation.

Two builds agree. 1,930/1,979 bytes equal raw. All remaining differences
are within 14 four-byte RELA fields (8 PLT32, 4 GOTPCREL, 2 PC32).
Writing S + A - P for each reproduces every target byte. census.json
records the raw differences, original bytes, symbol bindings, FDE/CIE
and 52-byte LSDA at 0x2945fc. bodies.bin holds the unlinked compiler
output. Only this FDE matches at indexed starts under these masks.
The earlier 0x180d5b0 visitor uses a different object. No twin credit.
Seven already registered helpers (912 bytes) reproduce with 31 bindings,
including 0x3032870 and the error formatter at 0x3046740. offline.log
records the bit, placement, boundary, data and unwind controls.

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7, Rust 1.95.0
and the pair packet's locked offline dependencies, run

```sh
set -eo pipefail
base=research/work-items/RE-004-fees-user
for part in pair outer sequence; do
    p=$base-$part
    bash "$p/build.sh" | diff -u "$p/build.log" -
    python3 -B "$p/census.py" | diff -u "$p/offline.log" -
    (cd "$p" && sha256sum -c MANIFEST.sha256)
done
objdump -d -Mintel --start-address=0x2f92520 --stop-address=0x2f92cdb artifacts/node/115/hl-node
```

build.sh specifies the two-crate, 16-unit ThinLTO build and runs only
reconstruction tests. census.py --write regenerates census.json and
bodies.bin. No captured code runs.

## Limits

The 938-byte dying_next at 0x3905690 differs at 769 non-relocation bytes
in this build, despite a separate sysroot window. The Location at
0x6473f88 agrees on /src/de/value.rs and 1096:17 but path prefixes and
lengths differ. GOT/PLT destinations do not prove their implementations.
Transitive helper, full data, component denominator and whole-image
identity remain open. Next compare the map collection visitor at 0x2b537f0.
