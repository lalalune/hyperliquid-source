# RE-008 #3926 · Which consensus events reach the clocked writer?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c5ea6f6edc. One full first-party comparison at ELF VA
0x4eca000..0x4eca5cf, end exclusive. No gate or denominator change.

## Evidence

[The replay](census.py) checks five incoming calls through RELATIVE
slot 0x64e7508. The sites at 0x2af81c6 and 0x2af8575 belong to
0x2af77f0. The sites at 0x2e09c7e and 0x2e0a35f belong to 0x2e098e0,
which references a Location for node/src/consensus/state.rs at
0x6451b88. The fifth at 0x2e19b47 belongs to the
[round transition](../RE-008-node115-advance-round-emulation/README.md).
This is a selected set of callers. The verifier decodes each from
its FDE start and checks the signed displacement at the call.

At +15 the sink reads the first byte. Subtracting two selects the
last entry on borrow. The other four cases use the difference. The
object table has five PC32 relocations against the event function.
Placing them at 0x91811c reproduces the full 20-byte table. Each
destination is a decoded instruction. The following cases cover the
valid input tags only.

| Tag | Entry VA | Label | Conversion | Serializer or to_value |
|---|---|---|---|---|
| 0 or 1 | 0x4eca0b4 | round advance | copy 176 bytes | 0x4d52430 |
| 2 | 0x4eca032 | in | 0x57e7f20 | 0x4ec8e80 |
| 3 | 0x4eca225 | execution state | load +8..+23 and +144..+151 | 0x4ec8170 |
| 4 | 0x4eca136 | out | 0x57e82e0 | 0x4ec9510 |
| 5 | 0x4eca1b8 | status | borrowed | 0x4ec8350 |

The four borrowed inputs use the pointer at +8. The owned change
shares its first byte with the outer event. The input and output
message branches destroy the temporary after serialization, including
unwind cleanup, via 0x4df83b0 and 0x4df8940. All five paths test
2^63+5, construct a null fallback on error, call 0x4ec7b10 and pair
its 72-byte result with a static label. They converge at 0x4eca564
on 0x4e40460, passing the writer and the tagged value. See the
[concise cleanup](../RE-008-node115-concise-cleanup/README.md),
[serializer comparisons](../RE-008-node115-consensus-json-value-serialize/README.md)
and [paired constructor analysis](../RE-008-i3926-consensus-ownership-qc-summary-consumer/README.md).

## Implementation and comparison

[event.rs](event.rs) implements this dispatch with Rust enums,
serde_json::to_value, lazy null substitution and recursive abbreviation.
[model.py](model.py) reuses the MIT types and abbreviation probe
from concise-cleanup. The payloads and extern Rust declarations are
partial native views. In particular, the borrowed slice for jailed
validators and static string labels are layout hypotheses. The sink
does not establish a wire format, timer behavior or successful I/O.
The helper models isolate the Tc path, delegate other message
conversions and keep the time sample and writer boundary out of line.
No probe is linked or executed.

One complete STT_FUNC and .text FDE. Zero raw-equal bodies, one
relocation-qualified. [Original object bytes](bodies.bin) agree at
1,313/1,487 positions. All 1,311 positions outside the 44 four-byte
PC32, PLT32 and GOTPCREL operands agree. With addend -4 and each
independently checked destination, placement gives 1,487/1,487.
[census.json](census.json) retains the symbols, positions, targets,
hashes and FDE addresses. The replay checks all five strings in both
ELFs, both RELATIVE helper slots, memcpy GLOB_DAT and the resume
PLT binding. The sink has no vtable calls. CIE, range, CFI and LSDA
agree excluding personality displacement, frame links, relocated
addresses and trailing CFI padding. [Raw log](offline.log) includes
both exception tables and helper lengths.

Two builds agree. Truncation, extension and all 1,487 single low-bit
mutations fail. Swapping the in/out labels retains 1,487 bytes and
fails outside the relocation fields. Using unwrap_or_default produces
1,088 bytes. An exploratory scalar pair in place of a slice missed the
unaligned vector store in the execution-state case.

## Reproduce

Repository root, Linux x86-64, Python 3.12 with pyelftools and Capstone,
rustc and Cargo 1.95.0. [build.sh](build.sh) uses the two existing
locked offline dependency builds, O3, PIE, checked overflow, ThinLTO,
16 codegen units, inline threshold 225 and three LLVM threads.
Intermediate objects stay under ignored work/.

```sh
d=research/work-items/RE-008-node115-event-sink
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/event-sink.log
cmp "$d/offline.log" work/event-sink.log
objdump -d -Mintel --start-address=0x4eca000 --stop-address=0x4eca5cf artifacts/node/115/hl-node
```

## Remaining gaps

Only the event sink receives comparison credit. The two message drops
and the change to_value instance reproduce all 664 object bytes from
concise-cleanup in this build. Their 13 relocation sites, types, symbol
roles and placements agree, as do their frame and exception data.
The verifier reuses the earlier endpoints, with Rust hash and local
section prefixes excluded from symbol role comparison. Callees beyond
those edges remain open. The other nine Rust functions have unequal lengths,
including 364/1,236 for recursive abbreviation and 178/642 for the
writer. The input and output projections are 132/960 and 63/1,420.
Complete types, nested data and relocations, integration and runtime
behavior remain open. Next test recursive sequence and object rebuilding
inside the abbreviation helper in the same build.
