# RE-004 #3913 FeeTracker user map result

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b79bcc3d07, fees lane. One rust-core Result specialization, identified
in the [owner inventory](../RE-004-node115-fees-owner-inventory/).
No first-party credit or acceptance gate change. Static offline analysis.

## Observations

The indexed direct caller 0x30809c0 calls [0x300fc10,0x300fdaf) at
0x3081154, 0x30812fe, 0x3081310 and 0x308132e. All coordinates are ELF
virtual addresses. The destructor checks the first word against the
high-bit sentinel. On the error path the byte at +8 indexes a seven-entry
relative table at 0x657058. Entries 0 and 1 reach +63, 2 through 4 reach
+270, and 5 and 6 reach +235. The success path checks the mask at +32
for zero, all ones and overflow. It steps through entries in strides of
256 at 0x300fcd6 and releases the vector capacity scaled by 256.

## Interpretation and comparison

[roots.rs](roots.rs) instantiates MessagePack decode Result cleanup
using the [tracker model](../RE-004-fees-tracker-drop/) with 20-byte
keys and a 224-byte user value. The hash and padding complete the bucket.
Exact source names and types remain inferred. The result drops differ
from the [referrer readers](../RE-004-fees-referrer-results/), which
share the 209-byte IO helper.

Two rustc 1.95.0 builds with eight codegen units, ThinLTO import limit
100 and overflow checks yield 362/415 equal unlinked bytes. Replaying
all 14 PC32, PLT32 and GOTPCREL fields with S + A - P gives full equality.
The census checks the STT_FUNC, FDE, CIE, LSDA, direct sites, GOT
relocations, unwind import and all seven dispatch relocations. It
requires a single matching indexed extent outside those fields. There
are no vtable operands. No additional normalization. Moving a field or
table entry by one, shifting either boundary by one byte at fixed length
or mutating any of 3,320 bits fails.

The hashbrown 0.15.2 raw table locations at 0x647a820 and 0x647a910
refer to line 2489 column 9 and line 169 column 43. The build remaps
the vendor path prefix to the observed target prefix. Both 24-byte
structures, the 69-byte path at 0x43b901 and the two dynamic pointer
bindings are checked. The positive build takes IndexMap from the
[sequence reader](../RE-001-node115-foundation-p07-seqmap-rmp-readers/harness/).
Substituting the [trading state](../RE-002-node115-trading-state-encoders/harness/)
build of IndexMap gives only 382 bytes. The latter harness also provides
the shared chrono, rmp-serde and allocator inputs. The test uses both
Result arms, malformed strings and map counts through 255.

The same objects place two previously registered functions, IO cleanup
0x3025e80 (189/209 raw) and vector cleanup 0x3004b70 (169/191 raw).
The bucket cleanup symbol binds to 0x3d95c80 but emits 172 bytes versus
397. Its body and the control remain in [census.json](census.json) with
no credit. [bodies.bin](bodies.bin) holds just the unlinked result.
Transitive panic behavior, the full reader, whole-ELF layout and component
denominator remain open. Next isolate the inlining context of the bucket.

## Reproduce

Use the repository root on Linux x86-64, Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and the locked offline dependencies. Only the independently
authored tests run. Neither the probe entry point nor captured code runs.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-user-result
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate via `python3 -B "$p/census.py" --write` and register via
`python3 -B "$p/register.py"`. Stage the packet before `make catalogue`.
