# RE-001 · In-place collection with an unsigned upper bound

Foundation #3906, rust-alloc. Linux x86-64 hl-node 115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Caller and loop evidence

The 136-byte FDEs at 0x2785420 and 0x50f9890 consume a five-word record.
The verifier decodes three direct sites from their enclosing FDE starts.
0x28cd7a0 builds the record at RSP+0x758. 0x538cd30 and 0x5397b50 use
RSP+0x738. All three store the same RCX into the first two words, RAX
as capacity, RCX plus eight times RDX as the end, then R12 or R13 as
context. They pass the address of RSP+0x130 as the output and compare
its first word with 0x1a2 after the call.

The loop at +48 reads an eight-byte element and compares it unsigned
against the context word at +184. The JAE at +58 exits on the first
element at or above the bound. A successful iteration writes the value
at the output cursor, advances both cursors by eight and loops until
the end. At these sites the write cursor starts at the same address as
the read cursor. The empty path bypasses the loop. Success stores the
capacity, original pointer and number of processed elements at output
offsets 8, 16 and 24 with tag 0x1a2. Failure stores tag 0xfa and the
offending value at +8. It frees the input once for nonzero capacity
with size capacity times eight and zero flags.

The [probe](probe.rs) models a consuming iterator with a fallible map
and Result collection. The error layout uses the discriminants observed
here and the [existing error envelope](../../../RE-004-i3908-b8-conversions-and-errors/harness/l1/src/err.rs).
The payload's domain, full enum, context type and original compiler flags
remain open. The input and output layouts were target-informed. The
synthetic test uses the host allocator to check first failure, equality,
unsigned extremes, zero bound, empty input and allocation reuse.

## Why byte 115 matters

Default level 2 emits the same extent and the same allocator relocation
but jumps to +134 for zero capacity. Disabling LLVM tail duplication
routes the branch to +100, matching both targets. Disabling tail merging
independently gives the same body and field. Both destinations contain
POP RBX and RET. The difference affects a local edge outside the mask.
The selected bytes are unmodified compiler output.

Across 272 bytes, 264 match raw and all 264 non-field positions agree.
Two relocation-qualified only, zero raw-equal or unmatched in this
selection. The single 136-byte section retains the zero GOTPCREL field
at +127 with addend -4 for _rjem_sdallocx. Both calls resolve to slot
0x64df4a0 with RELATIVE addend 0x635de30. Flipping one bit per position
rejects 264 mutations outside the fields. Eight masked changes fail slot
validation. No captured code runs and no gate changes.

## Replay

From the repository root with the indexed ELF, Capstone 5.0.7 and
rustc 1.95.0 with x86_64-unknown-linux-gnu installed, run

```sh
p=$r
tmp=\$(mktemp -d)
rustc +1.95.0 --test --edition=2021 -O "\$p/probe.rs" -o "\$tmp/native"
"\$tmp/native"
python3 "\$p/verify.py" > "\$tmp/replay"
cmp "\$p/offline.log" "\$tmp/replay"
python3 -m unittest discover -s tests -p test_foundation_bounded_collect_115.py
python3 tools/byte_window_overlaps.py
```

Use --emit only to regenerate the archive, records, shard and pins.
