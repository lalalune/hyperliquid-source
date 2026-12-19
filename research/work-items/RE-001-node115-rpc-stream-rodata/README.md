# RE-001 #3929 · End-of-value switches in the RPC build

Foundation and evm-rpc, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[RPC harness](../RE-011-i3922-evm-rpc-server-macro/) at 384836c2c7.
Which bytes do the fourteen adjacent serde_json stream tables classify,
and can the compiler predict the destinations for each reader?

## Evidence

The contiguous range **[0x5cda28, 0x5cecc0)** contains fourteen
340-byte inputs. Each consumer subtracts 9, compares the unsigned
result to 84 and uses a signed dword dispatch for bytes 9 through
93 inclusive. The same nine inputs, decimal 9, 10, 13, 32, 34, 44,
58, 91 and 93, reach one branch. The other 76 reach its alternative.
The out-of-range path checks 123 and 125 separately. Both braces go
to the nine-byte group's destination. All other out-of-range values
fall through to the 76-byte group's destination.

At 0x1d6b2d7 the guard `77 3b` jumps to 0x1d6b314. The LEA at
0x1d6b2d9 (`48 8d 0d 48 27 86 fe`) selects 0x5cda28. The words for
bytes 9, 10 and 11 are `c3 d8 79 01`, `c3 d8 79 01` and `f6 d8 79 01`.
They reach 0x1d6b2eb twice and 0x1d6b31e once. This agrees with
`StreamDeserializer::peek_end_of_value` at lines 2428–2441 in the
locked serde_json 1.0.152 source (`source/z_vendor/serde_json/src/de.rs`
under the build output). End of input has no table index.

Across the 14 functions there are 12 different pairs of offsets.
0x5ce0cc, 0x5ce220 and 0x5ce770 share +251 and +346, although the
third consumer has a different compiler hash. The apparent 688-byte
run of plausible destinations at 0x5cdb7c is misleading. The next
input starts just 340 bytes later at 0x5cdcd0.

[Records](records.json) include symbols, lengths, input hashes and
LEAs as instruction offset, table offset and bytes. ELF VAs equal file
offsets for this data section. [Linked data](linked.bin) follows VA
order. The other 19 inputs include raw-value decoding, error formatting
and method dispatch dependencies from the same build. Ownership follows
the registered consumers. The 5,648 bytes include 5,472 foundation
dependency bytes. No path or method body is inferred from table size.

## Comparison

[Replay](stream.py) checks whole FDEs against post-ThinLTO object
symbols with the [decoder comparator](../RE-001-node115-decoder-switch-rodata/tables.py).
Only zero four-byte code relocation fields of kinds 2, 4, 9, 41 and
42 may differ. The [source check](../RE-001-node115-reader-variant-rodata/variants.py)
matches 25 compiler hashes directly and eight after checking and
undoing 53 previously placed code fields. Each PC32 LEA must imply
the same aligned VA for its input. Each initially zero word has a local
PC32 relocation. Compute the consumer VA plus symbol offset and addend
minus the cell VA. Capstone and GNU objdump check the destination
as a local instruction. The classifier also checks the guard,
index scale, signed load, addition, indirect jump and both brace tests.

All 1,412 words match with no data masks. Both four-byte shifts
and first, middle and last bit-flip controls fail per section.
Reusing four sibling placements fails at all 105 words. See the
[offline comparison](offline.log). Code, external calls, independent
layout, vtables, unwind and acceptance gates receive no credit.
Next check the raw-value readers' distinct byte classes.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2),
GNU binutils 2.42, Python 3.12.3, Capstone 5.0.7 and cached locked
dependencies. The [build](build.sh) vendors offline in scratch and
uses the harness's release ThinLTO, 16 codegen units and overflow checks.
Initial discovery used `--discover --register` then `make catalogue`.
No captured binary runs.

```sh
p=research/work-items/RE-001-node115-rpc-stream-rodata
for out in work/rpc-stream-a work/rpc-stream-b; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/stream.py" "$out" > "$out/replay"
    cmp "$p/offline.log" "$out/replay"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
