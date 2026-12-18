# RE-005 #3912 · Remaining Action payload writers in 0x24064f0–0x2413ef8

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `8e5c836fd4` with the [peer](../RE-005-action-payload-links-24064f0/README.md)
and [unwind](../RE-005-action-unwind-2407270/README.md) packets.
Static analysis only. All target coordinates are ELF VAs with exclusive ends.
No new text windows or acceptance gate requested.

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

Can the other 25 of the 75 literal-backed payload writers be placed, including
the eight that did not reproduce with 24 or six codegen units? The original
unlinked bodies and ordered compiler fields come from
[RE-010](../RE-010-alt-action-serializers/README.md). All 25 are distinct
first-party windows.

The [comparison](comparison.json) gives complete FDE bounds, before/after
byte differences, source offsets into [placed.bin](placed.bin), masks and
predicted versus observed xrefs. Peer pairs are caller VA and operand offset.
The 442-byte AgentSendAssetAction at [0x2409cc0,0x2409e7a) serializes
destination, sourceDex, destinationDex, token, amount, fromSubAccount and
nonce. See [offline.log](offline.log) for the disassembly.

## Reconstruction and controls

[reverse.py](reverse.py) uses the same placement procedure with the roles
reversed. The 50 previously measured writers supply observations from the
original ELF. No placed output feeds the prediction. The two rounds are
cross-validation within one known cohort, so the results are correlated.
Each writer is measured once. Symbols must agree within a build including
LLVM suffixes. Alternatives without peer evidence cast no vote. Conflicting
destinations remain masked. The peer procedure also checks literal bytes,
table arm offsets and panic roles. It encodes signed S − P − 4 only at
four-byte ELF relocation fields. All predictions must survive replacing
all 25 measured bodies with ff before reading any of their operands.

[Symbols](symbols.json) supplement the two earlier configurations. For the
eight new rebuilds [objects.json](objects.json) records every compatible
object instance, SHA-256, full symbol and raw frame pair. [unwind.json](unwind.json)
compares complete frame records at measured placement with only the CIE
distance and PC-relative start recomputed. The eight VAs must be disjoint
from the previous 67 and together exhaust these 75 writers. Every build
alternative must pass. Shifting the CIE or start and flipping a bit in the
range or first CFI instruction must fail. No LSDA occurs in these records.

## Results

| Complete writer FDEs | Before | After |
|---|---:|---:|
| Equal bytes of 16,005 | 14,425 | 15,939 |
| Raw-equal functions | 0 | 16 |
| Relocation-qualified only | 25 | 9 |
| Unplaced fields | 446 | 20 |

All 426 predictions agree (258 PLT32, 24 GOTPCREL, 134 literal, seven
Location and three table references). Shifting each by eight bytes fails
426 times. One flipped instruction bit fails 25 times. For 0x2409cc0 the
first six entries call 0x2592c10 and nonce calls 0x25a3fb0. Two references
remain masked and the raw count rises from 379 to 436. 0x240d140, 0x2410010
and 0x2412830 now agree entirely. The earlier 24- and six-unit builds
failed to reproduce any of these four writers.

| Additional unwind coverage | Rust configuration |
|---|---|
| 0x240beb0 | inline-maps, 16 units |
| 0x240c570 | inline-maps, 16 and four units |
| 0x240ba90, 0x240d140, 0x240eef0, 0x2410010, 0x2412830 | default features, 12 units |
| 0x2409cc0 | inline-maps, four units |

All 600 frame bytes match after placement. The 17 object alternatives for
6,735 text bytes pass 68 corruption checks. Together with the earlier two
packets, these 75 writers have 45 raw-equal and 30 relocation-qualified
bodies, 42,547 of 42,736 equal bytes and 4,968 placed FDE bytes.

## SendToEvmWithDataAction field calls

The 12-unit writer at 0x240eef0 also exposes why an equal caller is
insufficient. [fields.py](fields.py) follows all six serialize_field PLT32
references into the same object. The six STT_FUNC symbols have LOCAL
binding in the shared harness CGU 07. The symbol ending 28ed7440871aba93E
also occurs in CGUs 09 and 10 at 145 and 524 bytes. Using the local 133-byte
definition is essential for the call at operand +849 to 0x2458a00.

[fields.json](fields.json) records the two builds' common object and body
hashes or bytes, every relocation and all target lengths. Four whole callee
bodies match outside their own object fields (0x2459210, 0x2458850,
0x2459dc0, 0x2458a00), each rejecting a one-bit opcode change. Two fail
the extent check, 159 versus 156 at 0x2458ea0 and 92 versus 107 at
0x24580c0 (source then node). No truncation or additional window credit.
The comparisons stop at the next call boundary.

## Separate 0x24580c0 build

At 0x24580f7 the target takes an 11-byte name at 0x5f174d, then jumps to
0x226b6b0. The bytes spell `Unvalidated`. The 92-byte field above instead
passes EvmBytes directly. [wrapper.patch](wrapper.patch) changes only an
isolated copy of the RE-010 sources. It wraps data in Unvalidated, inlines
both Serialize implementations and adds Named<EvmBytes> to the shared
harness to keep the newtype name variable. Wrapping alone still produced
92 bytes. The change tests an inference about the original source.

[wrapper.py](wrapper.py) finds the compiled field by both literals and
requires the same object to contain its SendToEvmWithDataAction caller.
[wrapper.json](wrapper.json) preserves the independent candidate and all
four operand records. 93/107 bytes agree raw and 91/91 agree outside
PC32 +17 and +58 and PLT32 +39 and +76 (all addends −4). The destinations
are 0x45a158, 0x25e8750, 0x5f174d and 0x226b6b0 in instruction order.
Changing either literal or corrupting the final return fails. This is a
vendored rmp-serde specialization, excluded from first-party registration.
It stays separate from the 25-writer comparison. The new caller is 887
versus 890 bytes and its field's two callees are 1,241 versus 1,184 and
342 versus 348. No whole-chain match is claimed.

## Reproduce

For clean builds use the [original RE-010 Rust inputs](../RE-005-action-payload-links-24064f0/README.md#reproduce)
from 9ec94ebe8c. The newer separate-unit harness changed the objects.
Replay the recorded comparisons in the current tree.

From the repository root on Linux x86-64, use Python 3.12 and rustc 1.95.0.
The RE-010 harness and lockfile build offline with ThinLTO, opt-level 3,
overflow checks, save-temps, four jobs and target x86_64-unknown-linux-gnu.
Use empty directories and the RE-010 fixed path. The first two commands
repeat the full extraction. The third replays archived records alone.

```sh
d=research/work-items/RE-005-action-writers-24064f0
python3 -B "$d/reverse.py" --build work/writers-first
python3 -B "$d/reverse.py" --build work/writers-second
python3 -B "$d/reverse.py"
python3 -B "$d/wrapper.py" --build work/writers-wrapper
python3 -B "$d/wrapper.py"
python3 -B "$d/fields.py" --objects work/writers-first/DEFAULT12
python3 -B "$d/fields.py" --objects work/writers-second/DEFAULT12
readelf -Ws work/writers-first/DEFAULT12/x86_64-unknown-linux-gnu/release/deps/shared-*.shared.*cgu.07.rcgu.o | grep serialize_field
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_serializers_115.py
make verify catalogue-check
```

## Remaining gaps

Sixteen symbol and four literal fields remain unresolved in this round.
The measurements depend on observed placements and do not prove helper
internals, GOT contents, data identity, vtables, linker layout, runtime
behavior or a component denominator. Next resolve the 0x2458ea0 mismatch and recover 0x226b6b0 in the same build as 0x24580c0.
