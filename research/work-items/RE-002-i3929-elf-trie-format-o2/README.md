# RE-002 #3929 · Why do the 0x7cb3a7 reference formatters differ by six bytes?

RR04, foundation allocation and rust-core dependency. Linux x86-64 node
#115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static dependency comparison at 26db8fca9f. ELF VAs, exclusive ends.
No first-party credit or gate change.

## Evidence

The [trie format comparison](../RE-002-i3929-elf-trie-format/) found
two longer bodies using the same 11-byte empty string at 0x7cb3a7 and
21-byte formatting object at 0x7cb3b2 as 0x43c5a00. The two Debug
tables have zero drop and method storage, size and alignment 8, and
one RELATIVE relocation at +24. The second is reached from Value
table 0x6485470 via 0x44ebb50 in the [mask packet](../RE-002-i3929-elf-trie-masks/).
This closes the last of that packet's four unmatched path methods
at the level of code outside compiler fields.

| Debug method slot | Target FDE | Depth | Level 3 size | Level 2 size | Raw equal |
|---|---|---:|---:|---:|---:|
| 0x648d4f0 | 0x43507a0..0x43508e5 | 1 | 319 | 325 | 310 |
| 0x648d590 | 0x4350cb0..0x4350df8 | 2 | 322 | 328 | 313 |

In the longer form, loads of the writer pair follow the zero-length
branch. In the shorter form they precede the length test. The two
forms also differ in register allocation and stack setup. The
compiler's complete level 2 sections select exactly one FDE each when
searching all equal sizes outside their relocation fields. The method
slots independently select those same starts. Parsed unwinding records
agree. Each has three PC32 fields for LowerHex and both literal
objects, and one GOTPCREL field for write. All have width four and
addend -4. For the 325-byte method these offsets are 240, 273, 314
and 284 respectively. For the 328-byte method add three to each offset.
[records.json](records.json) records every field, both source offsets,
target hashes and FDE record addresses. [bodies.bin](bodies.bin) contains
the two complete unlinked compiler sections.

## Implementation and comparison

Use the previous packet's independent [path.rs](../RE-002-i3929-elf-trie-format/path.rs)
and locked nybbles 0.4.8 with ruint 1.20.0. Change only the optimization
level of the final rustc command. Two matches outside eight fields,
623/653 raw bytes and 621/621 outside the fields. No entire raw match.
For each method reject a truncated extent, a changed opcode and a
changed destination in each of the four fields. Both builds agree on
the literals and write GOT slot 0x64df6f0 pointing to 0x1680500 in
the matched methods. No extra data bytes are counted.

**Negative result.** The level 2 build emits a 428-byte LowerHex with
102 unequal bytes outside its fields against 0x43be570. The level 3
build agrees outside the fields there. See [offline.log](offline.log)
for the full mismatch offsets. These are separate build witnesses.
No single-configuration closure, original optimization profile, indirect
writer implementation or whole-ELF identity follows. Next vary ThinLTO
import context to seek both results in one build.

## Reproduce

Linux AMD64, Python 3.12.3, rustc 1.95.0 (59807616e). The existing
alloy consensus harness lock is
`80776e1a5a2d58ee93ee729c34e10140b6311c9eab5df77cbc6b945a5b70d48f`.
With cached locked dependencies run from the repository root

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-trie-format-o2
for d in A B; do
    bash "$p/build.sh" "work/i21path$d"
    python3 -B "$p/check.py" --check "work/i21path$d" >"work/i21o2$d.report"
    cmp "$p/offline.log" "work/i21o2$d.report"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Generation uses --record then --register before the two --check runs.
Only the existing rust-core shard receives these two entries via
upsert_windows. No captured or compiled executable runs.
