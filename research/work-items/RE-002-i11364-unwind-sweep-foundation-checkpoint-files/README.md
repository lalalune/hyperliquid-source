# RE-001 #3906 and RE-002 #11364 | Checkpoint files and boxed state

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 80b715fb001cf3b9fc3299a680424f9c919ad36e plus this packet. Static
analysis and offline compilation only. No probe or captured binary ran.

## Which code and exception records are shared?

One 796-byte compiler object fits two readers. Both have the same unwind
instructions and five LSDA call-site rows, including landing pads at offsets
762, 738 and 736. The readers have different direct call destinations.
This corrects the shared JSON callee interpretation in the
[earlier observations](../RE-001-node115-foundation-boxed-file-reader/).
The original record remains intact.

| Reader | Call at +0x21e | JSON visitor via +0x4a | Visitor bytes | MessagePack call at +0x29a |
| --- | --- | --- | ---: | --- |
| 0x26a3610 | 0x1d74270 | 0x1f3d760 | 2,115 | 0x1b44f30 |
| 0x422e410 | 0x3ef18b0 | 0x404c260 | 2,242 | 0x3266520 |

Each JSON visitor compares the length with eight at +0x16d and loads
`exchange` as a little-endian immediate at +0x175. At +0x182 equality
branches to +0x200. The 5,239-byte MessagePack decoders use +0x594 and
+0x5ab and branch on inequality to +0x2a7. At reader +0x29f a tag of
nine falls through to the word load at rsp+0x70. Five of six inspected
reader callers test AL bit zero. The sixth compares RAX with one. The
caller at 0x564a68c returns RDX through RAX when the low bit is clear.
This supports a single-word success value. The underlying snapshot type
and the complete decoder implementations remain unverified.

The [regular-file predicate](../RE-001-node115-foundation-listing/) has
two calls inside 0x153fe90. The first branches on nonzero and the second
on zero. The [directory-removal guard](../RE-001-node115-foundation-remove-dir-if-dir/)
is reached through slot 0x64e0a08 at 0x5a66121. Its negative predicate
and null retry result take the same exit. A non-null result reaches the
indirect drop. These are independent checks of file helpers. They do not
establish a call chain between the readers and removal.

## Object and branch checks

[Two offline builds](build.sh) used the three existing MIT probes, locked
dependencies, rustc 1.95.0 and ThinLTO. The listing build uses the reader's
dependency artifacts. It stops before linking. [Compiler records](records.json)
retain raw code, symbols, relocations, addends and unwind fields. The
[replay](replay.py) requires a single reader object for both placements,
with only the target start changed.

| Address | Role | Bytes | ELF fields | Historical fields |
| --- | --- | ---: | ---: | ---: |
| 0x1502770 | removal guard | 85 | 3 | 3 |
| 0x150bd10 | regular-file predicate | 186 | 11 | 8 |
| 0x26a3610 | node reader | 796 | 24 | 24 |
| 0x422e410 | ABCI reader | 796 | 24 | 23 |

The [prior placement records](../RE-001-node115-agy-foundation-relocation-fields/)
already had resolved operands at predicate offsets 155, 176 and 182 and
ABCI reader offset 792. The replay recovers these four from two GOT slots
and the resume PLT address. It checks the old source digests separately,
then places all 62 original four-byte ELF fields and compares all 1,863
bytes without masks. Capstone 5.0.7 checks operand destinations and
[66 selected instructions](branches.json). The [ledger](results.tsv)
adds four exact six-field unwind comparisons. No extra code coverage,
whole-component identity or callee equivalence is claimed.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) for the base and changes above. Twelve tests passed. Repository verification stopped at the EVM RPC packet digest.
- Proof of change: [Corruption controls](../../../tests/test_foundation_checkpoint_files_115.py) change the JSON and MessagePack destinations, field names, lengths, tag, pre-resolved operands, object identity and branch conditions. Each change is rejected.
- Runtime logs: [Static and offline results](offline.log), [compiler objects](records.json) and [target branches](branches.json).

Run from the repository root with the locked dependencies cached.

```sh
packet=research/work-items/RE-002-i11364-unwind-sweep-foundation-checkpoint-files
out=$(mktemp -d)
make doctor
make verify
make reproduce
bash "$packet/build.sh" "$out/rebuild"
python3 -B "$packet/replay.py" --objects "$out/rebuild"
python3 -B "$packet/replay.py"
python3 -B -m unittest -v tests/test_foundation_checkpoint_files_115.py tests/test_foundation_boxed_file_reader_115.py tests/test_foundation_remove_dir_if_dir_115.py
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```
