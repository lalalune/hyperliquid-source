# RE-005 #3912 · Borrowed MessagePack vote variants

Action-wire dependency, Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 435cc5d468. Can one build account for both tagged variant
methods called by 0x50cd9b0, including the fallible map header write?

## Evidence

The Action call at 0x4d85e1a loads Action, ValidatorL1Vote, type and
validatorL1Vote. The 5208-byte caller passes the name pointer in r9 and
pushes field count and name length. [The census](census.json) records
the literal addresses, instruction blocks and every destination. The
[RE-010 vote study](../RE-010-i3912-validator-l1-vote-rmp-bytes/)
supplies the original caller lead.

| Variant | Call | Fields | Complete target FDE |
|---|---|---:|---|
| G | 0x50cdaf2 | 2 | [0x51176c0, 0x51179f6) |
| C | 0x50cdbc5 | 2 | same tuple method |
| P | 0x50cdc90 | 2 | same tuple method |
| Q | 0x50cdd63 | 2 | same tuple method |
| E | 0x50cde55 | 5 | [0x51180b0, 0x51183d9) |

Both dereference the delegate at +0x40 and load a second pointer before
reading capacity and length. At decimal +48 equality sends the tuple
to +469 and the struct to +459. Both use finish_grow at 0x5963650.
The failed growth paths store 0x2600000003, consistent with the probe's
OutOfMemory conversion. The capacity recheck can reach 0x5963a10.
+67 writes fixmap 0x82. +85 stores 2 at rsp+32, inside a temporary
passed at rsp+16. That immediate alone does not establish a field type.

Both call 0x530fee0 for the tag and value. The direct key path calls
0x57cf860 and the buffered path 0x57cf5d0. The latter checks u32::MAX
at +249/+245 and branches to +714/+703 on overflow. Both panic
descriptors point to encode.rs line 525 column 17. Tuple capacity is
scaled by 64 with high-bit and size checks. The struct multiplies by
80 and compares the count with floor((2^63 - 8)/80). The zero count
paths select address 8. The success stores at +604/+593 set vector
length to zero. This supports distinct buffers for Content and keyed
Content. The borrowed indirection and distinct write_str calls
distinguish these methods from the owned writer at 0x5117420.

## Implementation and comparison

[build.sh](build.sh) uses the [CSigner probe](../RE-005-i3912-csigner-owned-variant/)
and its temporary serde 1.0.229 changes, retaining both method pointers
and using to_vec_named. The locked RE-010 dependencies are built offline
with rustc 1.95.0, ThinLTO, overflow checks, opt-level 3 and ten driver
codegen units. Only disposable sources change. The control marks rmp
0.8.14 write_map_len inline. Both methods then differ at exactly +90
outside relocations, storing 0 in place of 2. For the positive build,
rmp-serde 1.3.0 inlines serialize_map and maybe_unknown_len_compound
unconditionally. Each length closure drops the successful Marker before
returning and propagates the same ValueWriteError. This is a codegen
experiment. The original fork and compiler settings remain unknown.

| Method | Raw object | Linked A / B | Equal outside 15 RELA |
|---|---:|---:|---:|
| tuple | 767/822 | 766 / 766 | 762/762 |
| struct | 754/809 | 754 / 753 | 749/749 |

Both clean builds produced identical object text. Only PC32, PLT32 and
GOTPCREL four-byte operands with addend -4 are excluded. The two sets of
symbols, placement, panic path hashes, linked bytes and raw differences
are retained. Replay checks object bytes and relocation shape across
builds and independently qualifies each linked body. Hash suffixes and
linked addresses can vary with build path. Every byte gets a single-bit
mutation. Outside operands it fails comparison, inside it changes the
resolved destination. Both one-byte extent changes fail.

Both 32-byte LSDA records match raw. The CIE and FDE comparison skips
personality displacement, CIE distance, initial PC and LSDA displacement.
The compiled struct FDE has four additional trailing DW_CFA_nop bytes
and the corresponding length change. The CFI programs otherwise agree.

## Reproduce

Run at the repository root on Linux x86-64 with pyelftools and GNU
binutils. Use fresh work directories. Neither ELF is run.

```sh
p=research/work-items/RE-005-vote-rmp-borrowed-51176c0
for x in a b; do bash "$p/build.sh" "work/br146$x"; done
python3 -B "$p/census.py" --builds work/br146{a,b} >work/borrowed146.log
diff -u "$p/offline.log" work/borrowed146.log
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" --register
python3 -B tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Remaining gaps

Entry, finish_grow, reserve, handle_error and overflow match outside
their own relocations. The direct and buffered write_str extents are
1270 vs 1201 and 532 vs 650 bytes. Local sdallocx and malloc span
152 vs 165 and 178 vs 194. Helper relocations and unwind, personality
identity, full path data, caller and whole ELF remain open. No vtable
operand identified. Only the two dependency windows are counted.
No gate change. Next compare the 5208-byte caller with these two
method pointers retained.
