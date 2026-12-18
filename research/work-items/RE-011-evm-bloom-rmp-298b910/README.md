# RE-011 #3918 | Owned 256-byte writers with outlined binary length

Component evm, vendored-crates dependency. Base 9c86125e2a.
Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Resolves the two 440-byte misses in RE-011-evm-fixed-rmp-3d40650.
No first-party credit or gate change.

## Observations

ELF VAs. The full .text E8/E9 scan finds one jump each and no calls.
The enclosing FDEs start at 0x233ae70 and 0x5b687e0. Linear decoding
from those starts confirms E9 at 0x233aeca and 0x5b6883a. The two
FDEs [0x298b910,0x298bac8) and [0x4e2e400,0x4e2e5b8) test byte +26.
The former passes length 256 to 0x25e80c0 and checks the result tag
before copying. At 0x298ba05 it compares remaining capacity with 255.
The slow path calls 0x231e050, then rejoins the copy at 0x298ba11.
At 0x298ba20 it calls memcpy and advances the length by 256. The
second copy uses length writer 0x57cf350 and reserve 0x5963a10.

The human-readable branch uses the digit table at 0x455d40, or
0x2a31790 / 0x4ef75a0 with the CPU feature flag set. String writers
0x25e8bf0 / 0x57cf5d0 receive length 514. census.json preserves the
target bytes, decoded calls, GOT operands and dynamic slot bindings,
full helper extents and both unwind records.

## Interpretation and comparison

The original single-width 543-byte specialization in the parent packet
inlined the binary header. probe.rs instantiates the published Alloy
FixedBytes serializer for several widths in one tuple. With the settings
below, write_bin_len remains out of line while the payload copy inlines.
The tuple provides compilation context only. These fields are consistent
with a bloom, but other 256-byte aliases are indistinguishable here.

One STT_FUNC stored once at offset zero. Two disjoint target windows,
zero raw-equal, two relocation-qualified. Raw agreement 406/440 and
408/440, with 404/404 each outside nine four-byte relocation fields
(PLT32, PC32, GOTPCREL, addend -4). Each symbol resolves uniquely per
site. All digit bytes agree. The 72-byte FDEs agree except for the
initial PC and CIE reference. No LSDA or direct vtable operand.
Helpers, CIE contents, final placement, and whole component identity
remain open. Next check the two write_bin_len targets.

## Reproduce

Linux x86-64 repository root, Python 3.12, Capstone and pyelftools.
Uses the RE-011-node115-evm-block-writers harness lock and parent
packet comparator. Two fresh cargo +1.95.0 build --release --locked
--offline -p evm_ser -j5 builds supply the rlibs for rustc +1.95.0
--edition=2021 --crate-type=bin --emit=obj -Copt-level=3
-Coverflow-checks=y -Ccodegen-units=8 -Clto=thin
-Cllvm-args=-inline-threshold=180 -Cllvm-args=-import-instr-limit=150.
Replays require exact code. Two local builds permit a bijection of numeric
ThinLTO suffixes only. Against the archived record, the parent comparator
also permits bijections of Rust 17h and anon. hashes and a change to the
object-relative CIE displacement after validating its referent. These
differences were observed across two checkout paths. CFI is exact. Only independent Rust
tests run. offline.log includes short writes, capacity and format tests
from the parent harness, substituted tail and header helpers, extent,
opcode and relocation controls.

~~~sh
D=research/work-items/RE-011-evm-bloom-rmp-298b910
python3 -B "$D/census.py" >work/bloom-replay.log
cmp "$D/offline.log" work/bloom-replay.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_evm_tx_rmp_structs_115
make verify catalogue-check
~~~

Regenerate with --write --register and make catalogue.
