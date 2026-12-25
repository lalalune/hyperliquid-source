# RE-001 #3929 · MessagePack pair sequence element at 0x531cfc0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 9ec5f3d02e. Static analysis only. S3 residual row 103764
has no neighbour attribution. Is the writer a generic sequence element
with direct and buffered output? Allocation foundation, dependency
vendored-crates. No gate change.

## Observations

ELF .text FDE at 0xf699d4 covers [0x531cfc0, 0x531d2a3), 739 bytes.
In the FDE [0x52f1fc0, 0x52f2808), calls at 0x52f2171, 0x52f22cd,
0x52f23e6, 0x52f248e, 0x52f25f4 and 0x52f2732 each load adjacent
words into rdx and rcx from offsets 0 and 8. [check.py](check.py)
decodes these instructions from the caller start.

The input test at 0x531cfe7 distinguishes the minimum signed 64-bit
word. This path follows +0x28 and tests byte +0xc of the referenced
serializer. The other uses the embedded serializer and byte +0x1c.
The corresponding inline headers at 0x531d074 and 0x531d103 write
0x92. When the respective byte is 2 the code calls the corresponding
array length helper with 2 instead. Each path writes the two inputs
through a single unsigned encoder and finishes the tuple.

| Path | Header | Two unsigned values | Tuple end |
| --- | --- | --- | --- |
| Direct | 0x57ceba0 | 0x57d00b0 | 0x5324f50 |
| Buffered | 0x57cee80 | 0x57cfd20 | 0x5325140 |

After a successful buffered end, the dword at +0x20 is checked against
0xffffffff at 0x531d17a before increment. The overflow edge at 0x531d296
references Location 0x64a46c8. Its relative relocation points to a
61-byte path at 0x43ec7e ending in rmp-serde/src/encode.rs. Line 525
column 17 is the checked increment of buf.elem_count in the vendored
1.3.0 source. The corresponding object relocation identifies src/encode.rs
with the same line and column. The path prefixes and lengths differ.
The GOT entry 0x64df520 resolves to 0x1681da0, which references the
addition overflow message at 0x46eadd.

## Inference and comparison

[seq.rs](seq.rs) instantiates the rmp-serde 1.3.0 SerializeSeq method
on MaybeUnknownLengthCompound with a (u64, u64) item. Copied slice
and deque iterators expose its two-word calling convention. This
establishes a matching generic implementation. The original collection,
integer newtypes and business meanings remain unknown. No caller credit.

[build.sh](build.sh) uses the locked RE-006 TWAP harness for dependencies.
In scratch copies only, it exposes FallibleWriter and sets inline hints
for the marker, tuple creation and element. It gives the same rmp 0.8.14
array length implementation separate inline hints for the initial tuple
and its fallback. A for loop in collect_seq preserves element order and
first-error propagation for these iterators. With try_for_each, four
codegen units gave 722 bytes and passed the pair by pointer. With the
loop, four units gave 739 but differed at offsets 574, 577 and 578
(comparison of the finish_grow result). Two units give the match.
These are probe settings. No original build flags are inferred.

[records.json](records.json) retains the raw differences, operand bindings,
hashes, edges and CFI rows. Two builds agree on [objects.bin](objects.bin).
700/739 bytes match raw and all 687 outside the 11 PLT32, one PC32 and
one GOTPCREL operand match. Each field is four bytes wide with addend
−4. The checker resolves each target operand, verifies helper roles and
distinct bindings, and compares all 16 decoded relative-PC CFI rows.
Neither side has an LSDA. Every one-bit mutation at each code byte and
a one-byte truncation fail, 740 controls. [offline.log](offline.log)
shows the four matching helper shapes outside their own operands and
four unequal helper extents. No helper, separate data or vtable credit.
No vtable dispatch was observed. Linked relocation identity, transitive
callees, physical unwind encoding and whole-ELF identity remain open.
Next compare the adjacent larger element at 0x531d660 after checking
current ownership and registrations.

## Reproduce

Linux AMD64, rustc 1.95.0 (59807616e), ThinLTO, opt-level 3, checked
overflow, two codegen units. Python 3.12.3, pyelftools 0.33, Capstone
5.0.7 and GNU readelf 2.42. The checker adapts the backstop and
runtime-config packet comparisons. Capture used --record, then
--register and make catalogue. Replay ignores symbol disambiguators.
No execution of the captured node or probes.

```sh
set -e
p=research/work-items/RE-001-node115-uint-pair-element
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/element-a work/element-b; do
    python3 -B "$p/check.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
