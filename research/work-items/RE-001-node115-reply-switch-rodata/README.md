# RE-001 #3929 · Action error reply switch placement

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 384836c2c7. Can one compiled input explain all bytes
of three reply tables, including the two placements away from the
[original converter](../RE-010-i3912-action-reply-converters/)?

## Evidence

Each 586-byte consumer has an LEA at +23. These are ELF VAs.
The data VAs equal file offsets.

| Consumer | .rodata | LEA | First word | Last word |
| --- | --- | --- | --- | --- |
| 0x25f77a0 | 0x5f0510 | 48 8d 15 52 8d ff fd | b7 72 00 02 | 2a 73 00 02 |
| 0x46de430 | 0x7d7b94 | 48 8d 15 46 97 0f fc | c3 68 f0 03 | 36 69 f0 03 |
| 0x4e4c690 | 0x9179b8 | 48 8d 15 0a b3 ac fb | ff 4c 53 04 | 72 4d 53 04 |

All three tables map tags 0 through 417 to the same local destinations.
The [Rust model](../RE-015-node115-action-error-describe/harness/msgs/src/lib.rs)
groups the 183 tags reaching +39 as Display without a configuration
check, 168 reaching +154 as Display with a flag-dependent check and
67 reaching +288 as a formatted public code with an unconditional
check. The model's Display implementation is a stand-in. No error
message equivalence or independent original variant names are claimed.

[Replay](replies.py) checks the model's explicit tag groups against
both the prior linked Rust jump offsets and the newly built object.
The registry uses a linked Rust excerpt. Undoing the 24 recorded
four-byte relocations recovers the exact compiler hash at all three
sites. The two scratch paths change the Rust symbol suffix
(`3ddaa3f2837d89c1` and `1de30aad817636f1`). After verifying the
legacy mangled name pattern the report uses `msgs::describe`.
All compiler and data hashes are compared exactly.

The [decoder comparator](../RE-001-node115-decoder-switch-rodata/tables.py)
checks complete FDE and symbol extents, allowing differences only at
zero code operands of four-byte relocation kinds 2, 4, 9, 41 and 42.
Each LEA supplies the aligned section VA. Each zero word has a local
PC32 relocation. Compute consumer VA plus local symbol offset and
addend minus cell VA. Capstone and objdump check the destination.
All 1,254 words match without masks. The other two placements reject
all 836 words from the first. Both four-byte shifts and first, middle
and last byte one-bit corruptions fail for each section.

[Records](records.json), [comparison bytes in VA order](linked.bin)
and [offline log](offline.log) cover 5,016 disjoint data bytes.
The prior packet established case offsets. This comparison adds
the compiled sections at their three placements. No code, external
callee, independent layout, vtable, unwind or gate credit. Next
compare the separate error Display table at 0x7d8c1c.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3, GNU binutils 2.42, Capstone 5.0.7 and cached locked
crates. [Build](build.sh) invokes the original offline build then
retains post-ThinLTO objects with save-temps. Initial registration
used `--discover --register` and `make catalogue`. Static only.

```sh
p=research/work-items/RE-001-node115-reply-switch-rodata
for out in work/reply-a work/reply-b; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/replies.py" "$out" > "$out/replay"
    cmp "$out/replay" "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
