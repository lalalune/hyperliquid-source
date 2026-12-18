# RE-009 #3910 · Slot checkpoint scan at 0x3d4a640

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 7f719da741. Can the slot scanner reproduce both batch
merges, the iterator cleanup and the MessagePack decoder in one object?

## Evidence

ELF virtual addresses, ends exclusive. The [constructor](../RE-009-i3923-abci-checkpoint-constructors/README.md)
loads 1,000,000 at 0x3c282b4 and calls 0x3d4a640 at 0x3c282bf.
FDE 0x125b41c spans 0x3d4a640..0x3d4ace4. [comparison.json](comparison.json)
preserves the full target and unplaced Rust bodies, intervening differences,
all branch endpoints, ELF RELA, frames and decoded cleanup regions.
Region tuples give offset, length, landing offset, action, landing
after one jump and covered call offsets, all relative to each entry.

The iterator seeks the prefix. Missing keys, a short prefix or a failed
comparison reach the tail at 0x3d4aafa. The suffix length check at
0x3d4a82e requires 52 bytes. A wrong length, missing value or decoder
error goes to the next row at 0x3d4a7b0 after any necessary cleanup.
In particular the indirect call at 0x3d4a7a6 belongs to error tag two.
No status call follows exhaustion here. The [other slot scan](../RE-009-i3910-slot-scan-match/README.md)
retains decode errors in 96-byte rows and queries terminal status.

Here each successful row consumes 88 bytes. The vector contains four
byte-swapped words, 20 address bytes at +32 and the decoded 32 bytes at
+56. The allocation limit at 0x3d4a69a equals floor(isize::MAX / 88).
At 0x3d4a9bf the incremented length is compared with the supplied
threshold. Below it iteration continues. Otherwise 0x3d4a9dd calls
0x3d4c090 and 0x3d4aaec resets the length after merging. Only a nonempty
tail calls that same fold at 0x3d4ab1f. Both paths copy 2064 bytes from
+0x1908 to +0xd0 and the fold output from +0x10f0 to +0x8e0 before
combining into +0xd0. The completed value returns to +0x1908. These
offsets are relative to the adjusted stack pointer.

## Implementation and comparison

[main.rs](main.rs) uses an optional running record consumed before
each fold, a closure returning a complete optional row, and direct
Vec::push. [plain.rs](plain.rs) shares the row specialization from
a separate crate. These source boundaries and the error model are
hypotheses. Separate key and value tests with an out-of-line append
probe gave 1666 bytes. Returning a pair and using direct push recovered
the extra address copy and register allocation for the stores.

The final STT_FUNC and object FDE give 1698 bytes and 332 instructions,
against 1700 and 334. Both allocate 0x2118 stack bytes. The three
following intervals agree exactly without relocation masks.

| Operation | Object offset | Node #115 interval | Bytes |
|---|---:|---|---:|
| Full batch counters through clearing the loop index | 0x3d5 | 0x3d4aa12..0x3d4aa61 | 79 |
| Full batch vector loop through back edge | 0x430 | 0x3d4aa70..0x3d4aad1 | 97 |
| Tail counters and vector loop | 0x519 | 0x3d4ab59..0x3d4ac11 | 184 |

Carry selects the unsigned maximum for each counter. Each vector
iteration swaps bytes per word, adds eight wrapping 16-bit lanes,
swaps back and advances by eight to 1024. The full batch alignment NOP
differs. Other differences include the tag-two dispatch and buffer
release tests, movdqu versus movups for the second half of the value,
its corresponding store, and reuse of r14 for the full batch result
pointer. All 28 compiler branch destinations have target counterparts.
The additional target jump occurs in cleanup.

Both CFI programs agree after the FDE augmentation. The target CIE
personality resolves to 0x5cad7b0. The LSDA prefix at 0x3050b0
contains nine call-site regions. The full and tail calls land at
0x3d4ac95 and 0x3d4ac97 and both jump to 0x3d4ac99. Rust emits eight
regions. Its full fold shares the iterator region and lands directly at
+0x657. The tail jumps there via +0x655. The comparator retains the
first 64 target table bytes and 60 object bytes. It checks the call-site
encoding and action prefix only. Remaining exception data is unresolved.

[check_scan.py](check_scan.py) checks all 34 zero four-byte RELA fields
with addend -4 by role, instruction form, repeated binding and target
slot or direct address. The Location check covers line 109 column 51
on target. Original paths, the dynamic error table and final link
remain open. Same-object decode at 0x3d48180 gives 362/417 raw and
357/357 outside 15 RELA, with matching CFI and 44 LSDA bytes. It already
has a window. The same-object batch fold gives 586 versus 639 bytes.
See the [downstream comparison](../RE-009-i3910-checkpoint-rayon/README.md).
No scan or fold registration, aligned score or gate change.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), GNU nm 2.42,
libclang, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
[build.sh](build.sh) uses the locked checkpoint-hash packages for Rayon
and node115-abci, the table-delete lock and binding patch for the DB
probe, and rowerror.rs from the slot scan match. Opt-level 3, overflow
checks, 16 codegen units in plain and eight with ThinLTO in the probe.
FFI symbols may remain unresolved. Generated bindings and Rayon warn.
Only static reads and compilation, with no execution of any binary under test.

```sh
set -eu
p=research/work-items/RE-009-i3910-slot-checkpoint
for i in c d; do
    bash "$p/build.sh" work/slot25$i >work/rebuild25$i.log 2>&1
    python3 -B "$p/check_scan.py" work/slot25$i >work/replay25$i.log
    cmp "$p/offline.log" work/replay25$i.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial recording used --write. Both builds reproduced [offline.log](offline.log).
Checks reject shifted and truncated bodies and tables, a changed entry
opcode and a nonzero first RELA operand. Every byte in each exact interval
rejects a low-bit flip, with shift and truncation controls. Next test
whether a separate consuming batch closure gives each fold its own
cleanup edge while retaining the shared stack slots.
