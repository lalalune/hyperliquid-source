# RE-001 #3906 · Which state does the vote-pair reader use?

Foundation allocation, serde_json and rust-core dependencies. Static analysis
of Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 2d8eb67800 with the adjacent [key](../RE-001-foundation-key-json/)
and [unit](../RE-001-foundation-unit-key/) probes. No captured code executed.

## Observations

ELF VAs, exclusive ends. Subtract 0x1000 for .text file offsets.
The call at 0x2806667 reaches the first FDE. It calls the vote reader
at 0x1dc63e0 and the state reader at 0x1dc646a. On the exceptional paths,
0x1dc66b5 and 0x1dc66df both call the second FDE. The comparison at
0x1da9564 tests the first word against 0x86. Equality selects the pointer
at +8 and a 40-byte free. Otherwise the call at 0x1da9592 takes the
original address. The tail jump at 0x1da95a8 and the exceptional call at
0x1da95ba both pass the address plus 240 to 0x1d9f610.

| Complete FDE | Raw equal | Outside relocations | Fields | LSDA bytes |
|---|---:|---:|---:|---:|
| 0x1dc62c0..0x1dc66f2 | 919/1074 | 914/914 | 40 | 108 |
| 0x1da9560..0x1da95e8 | 104/136 | 100/100 | 9 | 32 |

## Inference and discriminating control

The model uses a tuple of VoteGlobalAction and ValueState, and a Result
over the same tuple. The branch on 0x86 corresponds to the error case.
The [unit-key probe](../RE-001-foundation-unit-key/) with Address and
the [specialization here](stage.py) with CValidator emit identical unlinked
bodies for **both** functions. Following their actual relocation symbols
distinguishes the two builds. This harness walks a BTreeMap of CValidator
and unit by value, which affects inlining. Type names remain hypotheses.

| Callee bound through the pair | #115 | Address | CValidator | CValidator equal outside fields |
|---|---:|---:|---:|---:|
| State reader 0x1eaa1c0 | 4190 | 4154 | 4190 | 3870/3870 |
| State drop 0x1d9f610 | 362 | 276 | 362 | 334/334 |

The state reader and both registered candidates here reference the same
state destructor symbol. The enum reader edge to 0x2943460 resolves in
codegen unit 11 with 5991/5991 bytes equal outside relocations. These
three existing helper comparisons receive no new credit. The tuple vtable
at 0x64210f8 has a method at +24. Its unit 13 Expected::fmt matches the
25-byte 0x26a13d0 FDE outside its PC32 reference to "a tuple of size 2".
The initial vote destructor at 0x1db1b80 misses at 790 vs 779 bytes.

## Following the destructor

The jump table at 0x5cf618 explains two differences in that first build.
Its entries 54, 64 through 68 and 101 reach the same location. The build
splits them in two. The target separates slot 100 from 102 and 109.
The initial build merges all three. Slots are zero-based after the index
adjustment at 0x1db1b87. [action.py](action.py) uses the sharing pattern
of [the action model](../../../src/node115-alt-trading-action-deserialize/src/vote_global.rs).
Seven optional strings share one wrapper. The ggg map has a separate
string key wrapper from iii and ppp. This is a layout test. The table
cannot identify the original text types.

The refined build matches all 110 offsets and the complete 779-byte
destructor, 664 bytes raw and 651/651 outside 32 fields. Replacing
entry 100 with 102 fails. The pair reader and Result keep the same
unlinked bodies and relocation shapes. Both reach that same destructor
symbol. Both state helpers and the enum reader still match in this
build, including CFI instructions and LSDA bytes. This existing destructor
gets no new window. The new comparison does not establish the identity
of every destination beyond it. [action.log](action.log) retains the
table, symbols, measured destinations and comparisons.

Following the state drop into unit 08 gives two negative controls.
The Validator dying_next at 0x244be40 has 958 vs 938 bytes. CValidator
at 0x2447f90 has the correct extent but only 140/906 bytes match
outside fields. The cleanup edge at 0x1d92aa0 matches 163/163 outside
fields in unit 00. No linked closure follows from these local matches.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12.3, pyelftools 0.33.
From repository root with empty output directories and cached locked inputs.

```sh
d=research/work-items/RE-001-foundation-vote-pair
python3 "$d/stage.py" work/vp14
python3 research/work-items/RE-001-foundation-unit-key/stage.py work/unit12
for out in work/vp14a work/vp14b work/unit12a; do
  src=work/vp14
  if test "$out" = work/unit12a; then src=work/unit12; fi
  CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=0 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$src/Cargo.toml" --target-dir "$out"
done
python3 -B "$d/census.py" work/vp14a work/vp14b work/unit12a >work/replay-pair14.log
cmp "$d/offline.log" work/replay-pair14.log
python3 -B "$d/action.py" --stage work/both14
for out in work/both14a work/both14b; do
  CARGO_BUILD_JOBS=3 CARGO_INCREMENTAL=0 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path work/both14/Cargo.toml --target-dir "$out"
done
python3 -B "$d/action.py" work/both14a work/both14b work/vp14a >work/action-replay14.log
cmp "$d/action.log" work/action-replay14.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1dc62c0 --stop-address=0x1dc66f2 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1da9560 --stop-address=0x1da95e8 artifacts/node/115/hl-node
```

Use --write on the census command to regenerate the records and body pack.
Registration uses `python3 -B "$d/register.py"` followed by `make catalogue`.

## Controls and limits

Two clean builds agree in all three inspected post-ThinLTO units.
[census.json](census.json) records the FDEs, CFI instruction streams,
LSDA bytes, symbols and individual four-byte PC32, PLT32 and GOTPCREL
fields with addend -4. [offline.log](offline.log) records raw differences.
Each mask selects just one #115 FDE of that size. Both checks reject
a redirected edge that passes masking, a one-byte shift, length changes
of one byte and all 9680 single-bit changes. The destinations are measured
from the target. Final link placement, complete transitive helpers,
CIE/personality, source paths and the read.rs 597:9 vs 570:9 difference
remain unresolved. Discriminant hashing stands in for ordering. No runtime
claim or gate change. Next isolate which iterator imports change
the two dying_next bodies while preserving the state drop.
