# RE-006 #3915 TWAP queue insertion and extraction

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base fdc5f7f63d9a9556c106652c6bf5a99eb8df04b8. Change types: non-ui.

## Reproduce

From repository root with Python 3.12, Capstone 5.0.7, binutils 2.42 and
rustc 1.95.0 (59807616e), using temporary local objects only

```sh
p=research/work-items/RE-006-node115-twap-advance-source/heap-bodies
python3 "$p/check.py" | diff - "$p/trace.log"
```

Independent MIT heap.rs instantiates sysroot alloc via function pointers.
No Cargo graph, linker invocation or captured execution. The script uses
rustc -O --crate-type=rlib with one then sixteen codegen units and ar,
objdump and objcopy. The latter configuration separates generic instantiations
across objects. Two fresh builds reproduce identical body bytes and relocations.

## Evidence

Runtime logs: trace.log contains static output, full unplaced hex, target
disassembly, input/output digests, FDE rows and each caller. ELF .text VA
minus 0x1000 gives the file offset. The four advance owners call push once
each and the four drains call pop three times each. See sibling due-batch
and RE-006-twap-advance-115 for the caller interpretations.

Proof of change and proposed dependency windows for the controller

| VA half-open | alloc BinaryHeap | one unit size | sixteen units raw equal bytes | placed equal bytes |
|---|---|---:|---:|---:|
|0x4ecae60..0x4ecb284|pop|1074|1052/1060|1060/1060|
|0x4ecb990..0x4ecbb4e|push|437|438/446|446/446|

No masks. Only object-declared GOTPCREL fields use slot + addend - field VA.
Pop +0x20a/+0x379 and push +0x150 bind memcmp at 0x64dfb50. Push +0x22
binds 0x64e5c18, RELATIVE to 0x43bbc60, the existing grow_one window
with 40-byte stride and alignment eight. Its body is outside these claims.
Test results: every single-position low-bit mutation fails full comparison,
including all sixteen relocation bytes. No caller bytes counted.

## Interpretation and limits

Entry layout is id +0, signed nonzero date +8, unsigned seconds +12 and
nanos +16, user +20. Empty pop writes zero date at 0x4ecaf86. A singleton
bypasses sifting. With two children the right key compares against the left
in timestamp, user then unsigned id order. SETLE at the selection adds one
for a smaller or equal right child. The lone child moves directly. The
upward pass moves a parent only when strictly greater. This explains how
equal siblings can affect the remaining array even when outputs tie.

The packed-date representation is inferred. The logical tracker uses CE
days. These comparisons establish two specialized library bodies only.
External libc behavior, allocation internals, enclosing tracker layout,
unwind metadata and whole-node identity remain open. No gate requested.
Next check the logical heap array against these packed operations across ties.
