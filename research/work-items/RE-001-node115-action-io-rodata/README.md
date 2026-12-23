# RE-001 #3929 · Action byte reader and serializer tables

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component action-wire. Source reference b79bcc3d07. Can the compiled
Action switches account for five 92-word tables, including adjacent
tables for identical code shapes?

## Observations

Addresses are ELF VAs. Data VA equals file offset. Each interval is
half open. Each LEA points to the first of 92 signed 32-bit cells.

| Consumer | LEA | Data interval | Local offsets for slots 0 and 91 |
| --- | --- | --- | --- |
| 0x2bcbbf0 | 0x2bcbc0a | [0x6095dc, 0x60974c) | 42, 383 |
| 0x2bce570 | 0x2bce58a | [0x60974c, 0x6098bc) | 42, 383 |
| 0x2bd8480 | 0x2bd8578 | [0x609d90, 0x609f00) | 264, 491 |
| 0x36b1600 | 0x36b161a | [0x799f5c, 0x79a0cc) | 42, 383 |
| 0x36b3f80 | 0x36b3f9a | [0x79a0cc, 0x79a23c) | 42, 383 |

Each row has 92 distinct in-function destinations. The writers subtract
134 from the first word and use index 20 on unsigned underflow. Their
LEAs precede `48 63 0c 88 48 01 c1 ff e1`. The reader instead uses
`48 63 04 81 48 01 c8 ff e0`. The retained switch does not show that
serde accepts a scalar byte as an Action. The [byte visitor](../RE-005-i3912-action-u8/)
explains the earlier error path.

Within each writer pair the two consumers have identical unplaced
instruction bytes and local case offsets. In both pairs function starts
differ by 10,624 bytes and section starts by 368. Every second-table word exceeds its counterpart by 10,256.
All 90 direct calls have corresponding instruction offsets and different
destinations, starting at +254 with 0x29acc40 versus 0x29acaa0
in the first pair and 0x46d57a0 versus 0x46d5450 in the second.
At 0x2bce570, 68 local case offsets coincide with the pair, eight
are seven bytes lower and 16 are eight bytes lower.

## Implementation and comparison

[Build](build.sh) reuses the locked byte visitor and the independent
[spot and stream serializer models](../RE-010-i3912-action-serializer-match/).
The [MessagePack serializer](../RE-005-node115-action-serialize-dispatch/)
uses the Wave-20 lock and a tagged serde model generated from arm
descriptions. The same two 10,621-byte consumers and both placed
tables agree with that alternative implementation. Its matching
184 cells get no extra credit. [Replay](action_io.py) checks the complete compiled code hash against
the registered source for each FDE. The [existing comparator](../RE-001-node115-rust-switch-rodata/replay.py)
requires equality to the target outside four-byte code relocation
operands of types 2, 4, 9, 41 or 42. The xref and object relocation give
the table base. Each complete zero-filled input section has one PC32
relocation per word. Each result is consumer VA plus object symbol
offset plus addend minus cell VA. Capstone and objdump both check
the resolved instruction boundaries. [Records](records.json) include
xref encodings, function lengths and unplaced hashes. Legacy Rust
symbol hash suffixes are omitted.

All [1,840 linked bytes](linked.bin) agree without data masks.
Moving each comparison by four bytes either way fails. Independent
one-bit changes at byte 0, 184 or 367 produce exactly the affected
difference. Reusing a placed twin would fail on all 92 words.

## Helper mismatch

The earlier byte visitor packet checks successfully from its saved
records. Its full fresh-build check fails the final metadata equality.
After stripping legacy symbol hash suffixes on the reader and its
three controls, [comparison](helper.log) isolates the remaining
difference to the call operand
at reader +7932 targeting 0x207bec0. The helper was 6,743 bytes in
that packet and is 6,383 in these builds. Both fresh builds reproduce
the entire 9,011-byte reader and its 92 cells. Replacing just the
Mode definition with the earlier version also leaves the helper
at 6,383 bytes. The reason remains open. No helper credit.

## Reproduce

Repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU objdump 2.42, rustc and Cargo 1.95.0, LLVM
22.1.2. Requires cached locked dependencies. ThinLTO, opt-level 3
and overflow checks enabled. Only static comparisons run.

```sh
p=research/work-items/RE-001-node115-action-io-rodata
for dir in work/io-a work/io-b; do
  bash "$p/build.sh" "$dir"
  python3 -B "$p/action_io.py" "$dir" > "$dir/result.log"
  cmp "$dir/result.log" "$p/offline.log"
  python3 -B "$p/helper.py" "$dir/u8lib" > "$dir/helper.log"
  cmp "$dir/helper.log" "$p/helper.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To repeat the historical source control in Bash, reuse the first
build's locked dependencies and recompile only the copied Rust inputs.

```sh
set -euo pipefail
p=research/work-items/RE-005-i3912-action-u8
out=work/io-old
deps=work/io-a/deps
mkdir -p "$out/input"
cp -r src/node115-alt-trading-action-deserialize/src "$out/"
git show db87a4b791:src/node115-alt-trading-action-deserialize/src/vote_global.rs > "$out/src/vote_global.rs"
source <(sed -n '/^d=\$deps/,$p' "$p/build.sh")
python3 -B research/work-items/RE-001-node115-action-io-rodata/helper.py "$out"
```

9f2f97903f later changed `src/node115-alt-trading-action-deserialize`: the
current reader compiles to 9,009 bytes, not 9,011, and its table no longer
matches by code. Check that directory out at 9f2f97903f^1 before build.sh.
Replayed that way on 2026-12-22, all five tables and every check pass.

For initial registration use `--discover --register` on the first
replay and run `make catalogue`. Only these five sections count.
Serializer payload types and helper identities remain inferred.
No code, callback, literal, vtable, unwind or identity gate credit.
Next check the central router at 0x2bda7c0 referencing 0x609f00.
