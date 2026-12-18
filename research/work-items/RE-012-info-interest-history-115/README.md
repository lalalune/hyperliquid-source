# RE-012 #3921 · Which keys and rows does aqav2InterestHistory write?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Info API. Static ELF analysis based on 4afce5e6d6. Linked addresses
use exclusive ends. No captured artifact or probe was executed.

## Observations

The [request table](../RE-001-i11361-w20-info-request-evidence/table.md)
names slot 53. Response dispatch 0x2f00c30 uses a relative table
at 0x642598. The slot reaches 0x2f00d1e. The call at 0x2f00d28
reaches 0x2efbad0, whose call at 0x2efbe09 reaches the complete FDE
0x2eb7720..0x2eb81fe. The empty branch at +0x7c reaches +0xc7 to
close the array. The ring path advances by 40 with value at +8.
Tree keys use scale four at +0x340, +0x4c0 and +0x7af. The key
is written at +0x53c and +0x839 via 0x2eac0b0. The shared value
writer at 0x2f14150 emits usdcSupply, effectiveRate, interest and
active in that order. A value error branches straight to the
epilogue at +0x94c.

At 0x2eac100 the date call path loads callback 0x2f018c0. Its
three loads reach the date via references. It jumps through
0x64e1158 to 0x1628bc0. The source relocation names Chrono
NaiveDate Debug. See also the previously registered [forwarder
and twin](../RE-009-node115-debug-forwarders/README.md). The
formatter vtable at 0x6460ba8 has size 24 and alignment eight.
The four method bindings and their object bodies place at
0x2ecaee0, 0x2ecae00, 0x2ecae10 and 0x2ecaec0.

## Interpretation and limits

[ser.rs](ser.rs) models a hybrid map of dates to 32-byte supply
rows and adapts the MIT amount probe. With the vendored Chrono
0.4.38 date type, the compiled Serde collect_seq matches **2709
of 2782 raw bytes** and all 2782 after placing 21 four-byte
relocations using S + A - P. Only this start matched outside
those fields among four single-start FDEs of equal length.
The complete CFI instruction stream and LSDA sites agree for
the writer. The integer control retains a four-byte key and
40-byte stride but yields 1837 bytes. Each shifted edge and a
flipped opcode fail equality independently.

The comparison records 12 helper placements without additional
credit. Source CFI has four more trailing zeros for the callback
and four fewer for 0x2ecaef0. The vtable, relative slots, escape
tables, field literals, formatting descriptor and tree panic
locations are checked. The vendor path at 0x6460bd8 differs.
Only panic coordinates are compared there. The formatter beyond
the slot, scalar field internals, request handling, linked unwind
pointers, external runtimes, original types and full component
identity are outside this result. No gate change.

## Reproduce

Run from repo root with cached dependencies and fresh directories.
[build.sh](build.sh) uses the locked risk-question-entry Serde and
allocator and the locked node-runtime num-traits. The latter uses
unwind and ThinLTO for compatibility. The vendored runtime Chrono
source is compiled with its serde feature against the same Serde
as the probe. Rustc 1.95.0 uses opt-level 3, overflow checks,
16 rlib codegen units and four for the ThinLTO static library.
The allocator emits two cfg warnings. [offline.log](offline.log)
records tool versions and both replays. [census.json](census.json)
retains raw, placed, target and control bytes.

```sh
set -eu
p=research/work-items/RE-012-info-interest-history-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/ser.rs"
for d in work/i33M work/i33N; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c interest.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i33M/interest.sha256 work/i33N/interest.sha256
```
