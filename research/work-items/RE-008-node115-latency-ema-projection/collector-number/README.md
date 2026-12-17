# RE-001 #3906 Foundation utilities — projected number serializer

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base c0422c28203832e679465a91595c2a1b43a144c7. Previously
collector-line used an arbitrary finite callback. This packet establishes
the numeric sink independently in src/node115-latency-ema-projection/number.rs.
Wiring it into the full frame is the next step.

## Evidence

Change types: non-ui

Proof of change: [offline.log](offline.log) gives full FDE disassembly,
ELF VAs, raw and placed compiler bytes and caller contexts. The full
.text rel32 E8/E9 scan and FDE decoding found both calls from 0x5057fe0
at 0x50581cd and 0x5058310 plus the sibling tail jump at 0x5077d3a.
Indirect callers remain open. The first word of the sink references
a byte vector. The sign-cleared value below the infinity encoding
formats into stack storage. Otherwise four literal null bytes are
appended. Both branches reserve on insufficient capacity and return zero.
The Rust references and success word model this ABI, without identifying
the original serializer type.

Proposed foundation registration **[0x56187a0,0x5618886)**, 218/230
raw equal and 230/230 placed, no masks. Two clean rustc builds agree.
The comparison places four object relocations as S + A - P, with A = -4.
The GOT destinations at +0x60 and +0x8d are 0x64e13d0 (RELATIVE to
0x5d0e4c0) and 0x64df508 (memcpy GLIBC_2.14). Rechecked the four
[zmij 1.0.23 linked functions](../../RE-002-node115-zmij-source-link/README.md)
against the ELF, excluding alignment. Both PLT32 fields +0xba and +0xdc
use the existing alloc registration node115-coll-w12-5963a10. The probe
includes a second Vec element layout so rustc retains generic reserve
arguments. Placement assumes those known destinations, without rebuilding
their full dependency graph or linking an ELF. No additional helper credit.
The [earlier inlined wrapper](inlined.log) with the same flags, inline
append and an exported forwarding function had 206 raw equal bytes and
reordered loads even after placement. This historical negative is excluded.

## Reproduce

Test results: From repository root, Linux x86-64, Rust 1.95.0, binutils
2.42, Python 3.12.3 and Capstone 5.0.7, using the vendored MIT zmij
source directly. check.py records the exact rustc -O commands and options
in build(). Only the independent test executable runs.

~~~sh
p=research/work-items/RE-008-node115-latency-ema-projection/collector-number
python3 -B "$p/check.py" | diff - "$p/offline.log"
rustfmt --edition 2021 --check "$p/probe.rs"
~~~

Runtime logs: [offline.log](offline.log) includes 13 numeric cases at six
free capacities each, all four wrong destinations rejected and 230 single
byte changes rejected. Token tests check the model. Target evidence is
the static comparison. No captured execution, allocator failure behavior,
whole-image identity or gate claim.
