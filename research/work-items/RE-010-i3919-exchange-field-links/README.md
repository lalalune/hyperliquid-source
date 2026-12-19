# RE-010 #3919 | Linking the Exchange state field visitors

Component exchange, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 01977902f981362759d6b808a9be646dd01fbff2. Static analysis only.
Can the rebuilt matcher for the 59-field Exchange record predict every
remaining operand and reproduce the unwind programs?

## Evidence

The [original Rust harness](../RE-010-node115-exchange-field-visitors/harness/l/src/lib.rs)
uses serde derive, two aliases and opaque values. Three symbols cover
these eight existing, disjoint .text FDEs. The reader column identifies
direct calls decoded from the corresponding reader FDE. All addresses
are ELF VAs with exclusive ends.

| Visitor | Start | End | Reader | First table |
| --- | --- | --- | --- | --- |
| RMP bytes | 0x2ba84b0 | 0x2baae94 | 0x1850600 | 0x608ebc |
| RMP str | 0x2baaea0 | 0x2baba07 | 0x1850600 | 0x609050 |
| JSON str | 0x2baba10 | 0x2bac577 | 0x1d7f620 | 0x609118 |
| RMP bytes | 0x3bd7d50 | 0x3bda734 | 0x2fd7260 | 0x7b2ae4 |
| JSON str | 0x3bda740 | 0x3bdb2a7 | 0x3efb050 | 0x7b2c78 |
| RMP str | 0x3bdb2b0 | 0x3bdbe17 | 0x2fd7260 | 0x7b2d40 |
| RMP bytes | 0x5474e00 | 0x54777e4 | 0x4827e70 | 0x9261f8 |
| RMP str | 0x54777f0 | 0x5478357 | 0x4827e70 | 0x92638c |

## Implementation and comparison

[replay.py](replay.py) takes the symbol names and starts from the prior
census. It checks fresh post-ThinLTO STT_FUNC bodies and RELA rows against
that census. The placement step gets the compiled objects, start VAs,
target .rodata and dynamic import metadata. It receives no node instructions.
The following rules are hypotheses tested against all eight copies.

* For each of 17 table references, split the compiler section at distinct
  table offsets, require a PC32 relocation to an instruction boundary for
  every cell, then scan aligned words B in .rodata for B + signed word =
  first rebuilt arm VA. Require exactly one full match. This tests all 553
  cells, including repeated arms and the nonmonotone references to subtables.
* For 330 merge operands use the complete aligned 16-byte entry. The 37
  distinct entries occurring only once bound a pool at 0x450260 through
  0x456810 inclusive (entry starts). Each other entry has exactly one
  aligned occurrence within those bounds. Unrestricted searches are
  ambiguous even for some full-width fragments.
* For 15 long-name references choose the unique occurrence nearest that
  visitor's independently located first table. Each name occurs eight
  times. For example the three MessagePack str copies select 0x60ced1,
  0x7ba4ce and 0x929758 for max_hlp_withdraw_fraction_per_day.
* All 15 GOTPCREL references name bcmp. Exactly one GLOB_DAT for that
  symbol has zero addend, at 0x64df9f8. No dynamic resolution was run.

The object section offsets include the relocation addend plus four.
Write each resolved VA minus the VA just past the operand as signed
little-endian i32 into the rebuilt body. No other code changes or masks.
[comparison.json](comparison.json) preserves offsets, types, addends,
candidate data, arm offsets, digests, call sites and unwind observations.
[placed.bin](placed.bin) holds the resulting Rust bytes. The original
objects' unlinked bodies remain in the prior packet. Both builds give
the same result. Incrementing any one destination by one fails, as does
flipping the low bit of any byte, dropping the last byte or adding one.
The repository unwind comparator finds equal ranges, CIEs and CFA
programs, including padding, with no personality, LSDA or type entries.
It resolves frame addresses, so this is a separate unwind comparison.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, GNU c++filt,
rustc 1.95.0 (59807616e, LLVM 22.1.2). Use the original locked vendored
workspace with release opt-level 3, overflow checks and ThinLTO. From root:

```sh
p=research/work-items/RE-010-i3919-exchange-field-links
src=research/work-items/RE-010-node115-exchange-field-visitors
(cd "$src" && sha256sum -c MANIFEST.sha256)
d=$(mktemp -d "$PWD/work/field-links.XXXXXX")
for n in a b; do
  export CARGO_TARGET_DIR="$d/$n" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
  (cd "$src/harness" && cargo +1.95.0 build -j4 --release --offline --locked)
done
python3 -B "$p/replay.py" "$d/a/release/deps" "$d/b/release/deps" > "$d/log"
cmp "$p/offline.log" "$d/log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q tests/test_exchange_field_visitors_115.py tests/test_exchange_i3919_*py
```

Creation used the same replay with --write followed by --register
(tools/byte_windows_io.py replace_windows), then make catalogue.
Registration retains the previous comparison in each entry.

## Results and limitations

8/8 raw-equal after placement, 0 masked-only, 0 unmatched. Raw bytes rise
from 45,259 to 46,767 (+1,508). Zero new windows. These copies do not
constitute eight independent algorithms. The table and pool rules use
this ELF's layout. They do not recover the full link order. No vtable
operand appears here. The external bcmp implementation, reader bodies,
value layouts, other callers and whole-component denominator remain
outside this result. Identity stays open. Next trace the map readers'
dispatch to individual value decoders, including the two alias cases.
