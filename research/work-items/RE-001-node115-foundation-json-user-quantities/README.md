# RE-001 #3906 · Two JSON User map visitors

Foundation, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ec97d88cb2. Can two visitors with the same key and number
readers be distinguished after normalization?

## Evidence

Each range is a complete .eh_frame FDE in half-open ELF VAs. The two
JSON visitors store a qword at offset 24 of each 32-byte row. Both
call 0x421a240 for the key and 0x3ef2dc0 for the value. Both growth slots
resolve to 0x43bbe20, which sets r9d to 32. Their other callers and
collector destinations distinguish the instances.

| Range | Map caller site | Growth slot | Collector | Raw | Outside fields |
|---|---|---|---|---:|---:|
| 0x3731490..0x373174c | 0x3c7c236 | 0x64e6758 | 0x3cb7ce0 | 652/700 | 644/644 |
| 0x3758270..0x375852c | 0x3c84d92 | 0x64e6738 | 0x3cbebb0 | 651/700 | 644/644 |

The first path leads from the global vote reader 0x4730610 through
0x46ad600 and 0x3c7bff0. Its collector is shared with MessagePack visitor
0x374d540. The second leads from 0x4087d80 through 0x3c84b60 and shares
its collector with 0x372caa0. At +0xd8 in the two collectors the calls
go to 0x3893910 and 0x388f670 respectively. The evidence supports two
User / u64 layouts. Unvalidated and Wei are model names. The nominal
types and the second parent field remain uncertain.

## Implementation and comparison

The MIT probe adapts the visitor and replay from the JSON integer votes
packet and uses the RE-008-alt-oracle-hip3-template map and User. A plain
next_entry() produced 612 bytes for both with next_key_seed out of line.
Specializing the key seed on both types exposes has_next_key and the User
reader in each visitor. The two distinct STT_FUNCs have identical unlinked
bytes but distinct growth and collector symbols. Each is used once. Swapping
either growth slot or collector preserves masked equality and fails binding,
even though the slots have equal referents. The replay checks end of input,
key and value errors, duplicate branches, the duplicate literal, shifted
starts, flipped opcodes and every changed displacement.

Two clean release builds give two relocation-qualified visitors, zero
raw-equal bodies. 1,303/1,400 raw bytes agree. All 1,288 bytes outside
28 four-byte PC32, PLT32 or GOTPCREL fields with addend -4 agree. The
census records offsets, names, targets, digests and exception data.
The shared unwind comparator checks the CIE, FDE and LSDA, accounting for
the personality, CIE reference, initial PC and LSDA pointer separately.

## Limitations

Subsidiary comparisons qualify has_next_key, the key and u64 readers
and custom error. The growth helper measures 88/100, peek_error 207/102
and the two collectors 450/444 bytes each (probe/target). The panic
Location is serde_json/src/read.rs 597:9 vs 570:9. No helper credit,
recursive closure, vtable, full data or linked ELF claim. No gate change.
Next compare the two collector sort paths to resolve the six-byte gap.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12 with assertions, Capstone 5, pyelftools and GNU c++filt.
Use fresh outputs. Cargo.lock and build.sh select offline ThinLTO,
overflow checks, v0 symbols and 16 codegen units. Only static bytes and
compiler outputs are read. No candidate or captured program runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-user-quantities
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/user25-$i"; done
python3 -B "$p/replay.py" work/user25-1 work/user25-2 >work/user25.log
cmp "$p/offline.log" work/user25.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses census.py
with --register followed by make catalogue.
