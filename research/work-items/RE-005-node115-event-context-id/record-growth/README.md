# RE-010 #3914 · Ledger append and growth

Linux x86-64 l1-shared, node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 10821253dcac055e3f0847699943e3d459694dec.

## Reproduce

From root on Linux with Python 3.12, pyelftools, GNU binutils 2.42
and rustc 1.95.0. Only the synthetic Rust test executes.

```sh
set -e
d=research/work-items/RE-005-node115-event-context-id/record-growth
for i in a b; do
  bash "$d/replay.sh" "work/i3914/grow$i" > "/tmp/grow$i"
  cmp "$d/offline.log" "/tmp/grow$i"
done
```

## Evidence

Previously ledger_send projected the append decision. The [raw log](offline.log)
connects it to the concrete vector specialization. ELF VAs, FDE header
fields and the relevant caller slice are retained. At 0x51ca51f the
length at +0xc0 is compared to capacity. Inequality skips the call
at 0x51ca538 on the vector at +0xb0. Both paths reload the buffer
at +0xb8, copy 248 bytes at index times 248 through memcpy@GLIBC_2.14
and commit length plus one. The linked append has different registers
and vector-relative offsets. Its growth and copy edges resolve independently.

## Implementation and comparison

Standalone src/node115-event-context-id/ledger_append.rs uses an aligned
opaque record for initialized inputs. The layout follows R8=8 and R9=248
in the resolved grow_one. The new capacity is max(4, twice old capacity)
for valid vectors. The test covers eight starting capacities and 1,040
appends with prefix preservation. The probe shares allocator code with
reserve calls and uses LLVM inline threshold 100 to keep finish_grow
out of line. No external dependencies or inferred original build flags.

Two identical logs. Full 0x5962a80..0x5962ae4 versus the linked symbol
has 95/100 raw equal, 92/92 outside PLT32 +54 and GOTPCREL +96 (four
bytes each). Two redirected slots and three body mutations distinguished.
Existing foundation coverage node115-w20-sysroot-mono-5962a80 overlaps
entirely. No registration or gate requested.

## Results and limitations

The 0x5963650 finish_grow destination differs in extent (233 versus
175 bytes). Whole caller identity, allocator internals, invalid states,
padding provenance and final ELF remain open. Next trace both exits
of handle_error at 0x141e264.
