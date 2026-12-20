# RE-008 #3926 · The latency writer and its two cursor layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 5786c1ec71. All addresses are ELF VAs with exclusive ends.

## Which calls write the map?

At 0x5a71e00 the [producer](../RE-008-node115-latency-ema-projection/collector-line/)
calls 0x4d55b50 with the address of a result at RSP+88. At 0x5a71e10
it passes that address in RDX to 0x4e3dfb0. The latter samples UTC,
handles rollover and calls 0x50e89d0 at 0x4e3e121. This is the remaining
line among the [six clocked records](../RE-008-node115-clocked-consensus-records/).
The output is a JSON array holding a timestamp and a sequence of pairs.
The writer appends LF on success and calls 0x14c37f0.

The [prior build](../RE-008-node115-latency-row-types/) matched the
sequence but produced 819 bytes for the 803-byte line, a five-byte
tree adapter and a 12-byte difference inside the floating-point
serializer. Here the line calls the sequence at 0x50e8b2a, and the
following calls match in the same linked Rust test program.

| Calls in 0x5057fe0 | Destination | Interpretation |
| --- | --- | --- |
| 0x5058143, 0x5058263, 0x50583b3 | 0x51345d0 | Step a borrowed B-tree iterator |
| 0x505819a, 0x50582dc | 0x4e1c250 | Write a 20-byte key with 42 bytes of text capacity |
| 0x50581cd, 0x5058310 | 0x56187a0 | Write a number or JSON null |

The row tests the input at offset 16 with NEG and JNO. The distinguished
word is the signed minimum. The cursor occupies nine words at RSP+40.
Tag 2 at the sequence entry selects two spans with stride 32 and value
offset 24. Tree iteration uses the count at cursor offset 64. The
four inactive words of the span form have no implied application meaning.

The key preserves leading zeros and uses lowercase hex with a `0x`
prefix. The value routine clears the sign bit and compares against
`0x7ff0000000000000`. Its finite path uses the zmij routine through
0x64e13d0. Infinities and NaNs supplied directly to the serializer
produce `null`. The [earlier projection](../RE-008-node115-latency-ema-projection/collector-number/)
describes the distinct upstream treatment. The tests inject these
values at the serializer boundary.

## What changed in the Rust model?

[latency.rs](latency.rs) keeps the previous map model. It uses the
standard borrowed tree iterator directly. An inline constructor and
an iterator observer place the nine cursor stores in a common block.
The observer checks strict key order with debug assertions enabled
and has no state in release. It never sorts the data. A single-field
Serde newtype preserves the float representation and reproduces the
instruction order for the two input loads. A generic row constructor
moves the map and timestamp into their tuple. A second key width and
a separately exercised vector of measurements keep the hex and reserve
helpers generic. Names, newtypes, observer and compiler settings are
reconstruction choices.

[build.py](build.py) uses the locked [RE-012 workspace](../RE-012-node115-tuple-line-writers/probe/).
The specialized build adds no-inline attributes to `collect_str` and
`collect_seq` in temporary serde_json 1.0.154 and serde_core 1.0.229
sources. The base probe retains separate `put` calls and inlines
`Writer::write`. The [hex build](../RE-008-i3926-incoming-stream-writer/build.py)
exposes the existing impl-serde 0.4.0 routine. These sources retain
their licenses. Compiler input has no node bytes or target addresses.

## Whole-function checks

| Function | Raw equal | Outside fields | Placed | Fields |
| --- | ---: | ---: | ---: | ---: |
| Clocked writer 0x4e3dfb0 | 571 | 566/566 | 630/630 | 16 |
| **Line 0x50e89d0–0x50e8cf3** | **752** | **747/747** | **803/803** | **14** |
| Sequence 0x5057fe0 | 1,260 | 1,245/1,245 | 1,313/1,313 | 17 |
| Tree step 0x51345d0 | 516 | 516/516 | 532/532 | 4 |
| Value 0x56187a0 | 218 | 214/214 | 230/230 | 4 |
| Key 0x4e1c250 | 237 | 232/232 | 260/260 | 7 |
| Tree release 0x5246190 | 821 | 821/821 | 845/845 | 6 |
| Map cleanup 0x4e4ea10 | 32 | 31/31 | 39/39 | 2 |
| Tuple cleanup 0x4e4f740 | 33 | 32/32 | 40/40 | 2 |

Only [the line](../../byte-windows/consensus-latency-writer.json) is
a new foundation window. [The verifier](check_link.py) binds the
clocked and fixed-time entries to one writer and uses a private
instance of the [link checks](../RE-008-i3926-query-writers/verify.py).
The [raw compiler sections](bodies.bin) and [comparison records](records.json)
span 21 whole functions. Together with the 398-byte hex check, the
[log](offline.log) covers 7,942 bytes, 170 fields and 36 exception
ranges. The row contains 203 instructions and six exception ranges.
The rebuilt clocked section also equals the earlier unlinked section.

Only zero four-byte PC32, GOTPCREL and PLT32 fields with addend −4
receive a value, computed as destination minus field address minus
four. Placement must first reproduce the test link and then the node.
Checks include imports, relative GOT values, literals, escape tables,
file suffixes and line/column pairs. Build prefixes may differ.
The object and local executable must match the native FDE extents,
CIEs, personalities, call-frame programs and exception records with
at most four extra trailing DW_CFA_nop bytes for alignment.

The same temporary dependencies with direct iteration and primitive
f64 serialization reproduce the 819-byte line and the 12 differing
value bytes. [Python tests](../../../tests/test_latency_writer_115.py)
also flip every stored byte, alter each field attribute and reject
truncated and extended bodies.

Seven adjacent functions still differ in this link. The local/target
sizes are 306/316 for timestamp collection, 301/354 for opening a file,
328/346 for flushing a buffer, 395/387 for rotation, 279/342 for liner
construction, 105/416 for cadence and 263/277 for cold writes. The
results establish no complete component identity or gate change.

## Reproduce

Linux x86-64, Rust 1.95.0, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. The comparison uses O3, checked overflow, ThinLTO,
16 PIC base codegen units and five node units in a PIE executable.

```sh
p=research/work-items/RE-008-i3926-latency-writer
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B -u "$p/build.py" --repeat --controls
CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only test_latency_writer_115.py
```

The initial generation used `--write`. Only [local Rust tests](check.rs)
execute. Stock, specialized and debug-assertion builds emit the same
three files (1,693,727 bytes total). They cover all 1,939 combinations
of capacity 0–17, valid head and length, 23 tree sizes through 4,097
entries and 8,192 sign, exponent and fraction combinations. A separate
oracle spells the keys and boundary numbers. The tests include 1,532
complete and short output limits, a disabled writer, date rollover
and both storage forms. The debug build rejects a repeated key.
A second compilation without a test harness reproduces the comparison.
No captured executable is run.
