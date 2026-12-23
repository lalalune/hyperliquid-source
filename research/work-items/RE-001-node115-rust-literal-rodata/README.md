# RE-001 #3929 · Rust literals and lookup arrays at PC32 references

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation lane. Discovery base b27db0c71e9ce7aa2e50279d6622ca97916b9fd7.
Which complete input objects are referenced by registered Rust code
outside the switch, Unicode, power, decimal, HPACK and zmij comparisons?

## Evidence

The [replay](replay.py) places 2,869 disjoint sections (65,605 bytes)
using 1,662 consumers. The first recorded references are 2,862 LEAs
and seven MOVUPS loads. The 1,175 distinct payload hashes reflect the
reuse of identical strings or tables at different target addresses.
[Raw data](compiled.bin) is in increasing VA order. [Records](records.json)
give symbols, unlinked code hashes, instruction bytes, relocation fields,
section names, lengths, addresses and component allocations. On #115
.rodata file offsets equal VAs.

- Chrono has identical 733-byte tables at 0x46b995 and 0x46bfcb.
  The parsing closure at 0x1627b00 selects the former at 0x1627b33
  (`488d0d5b3ee4fe`). The date formatter at 0x1628bc0 selects the
  latter at 0x1628bf1 (`488d05d333e4fe`). Between them, the
  401-byte add_days input at 0x46bcaa and 400-byte from_isoywd_opt
  input at 0x46be3b have distinct compiled extents.
- At 0x50c7f39, `0f1005e33585fb` loads the last 16 bytes of the
  25-byte string registerTokensAndQuestion at 0x91b51a. The object
  addend is +5. Taking the effective address as the start would
  skip nine bytes. The load at 0x50c80ae has addend +8 and starts
  twelve bytes into registerQuestionFromTemplate at 0x91b5ba.
  Four loads reference interior bytes. The complete objects are
  equal even where the instruction only reads the tail.

## Method and controls

Use the eleven locked builds in the [dispatch packet](../RE-001-node115-rust-dispatch-rodata/README.md).
Discovery groups registered FDEs of matching digest by length and first
byte. Require the compiled function to span its section and match all
code bytes except zero-filled four-byte RELA fields of types 2, 4, 9,
41 or 42. Require PC32 and a decoded RIP operand whose displacement
ends the instruction. Section start equals field VA plus signed
displacement minus symbol offset minus addend. Take only unmerged
PROGBITS input sections of at least eight bytes, flags exactly ALLOC,
without relocations. Check alignment, both .rodata boundaries and the
whole payload. Require a mismatch one byte to either side and exact
detection of first, middle and final bit mutations for every input.
No masks on data. The already compared 0x950b00 is explicitly excluded.

Choose the first matching reference per VA in build order and sorted
object order. Allocation follows that code window. This identifies one
consumer without claiming exclusive ownership. Boundaries are input
section boundaries, which can include several adjacent literals.
No other call, helper, data, unwind or gate claim.

## Reproduce

From the root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7 and
rustc/cargo 1.95.0. Reuse the dispatch build output if available.
Registration used --discover --register then make catalogue. The
default replay restricts the search to recorded consumers. Static only.
Harness and upstream dependency licenses apply.

```sh
p=research/work-items/RE-001-node115-rust-literal-rodata
out=work/dispatch-build
bash research/work-items/RE-001-node115-rust-dispatch-rodata/build.sh "$out"
python3 -B "$p/replay.py" "$out" >"$out/literals.log"
cmp "$p/offline.log" "$out/literals.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

Next resolve merged constant pools using their entry strides and the
individual referring operands.

Owner update 2026-12-23: 5 data windows whose only consumer is an EvmContract decoder moved with that consumer from evm to assets (evm ownership pass 6, RE-001 moved-windows.tsv). records.json component fields and the fp-evm / fp-assets shards were updated; bytes are unchanged. replay.py now passes an exact bool to require() for the object-file check (tools/byte_progress.py refuses lists since bad2042874).
