# RE-009 · Persist EVM checkpoint height and LtHashes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `043140db1f03cf49f10d462436a5f385ad28abb3` plus the local
RE-009 storage work. Static ELF analysis and isolated offline Rust probes.
Only the reconstructed binary runs.

## Caller and layout evidence

The restore call at 0x446878f targets 0x422f320 with a u64 and a path
ending in cp_checkpoint_height. The cache writer at 0x38c263b calls
0x422f030 for lt_hashes.json. The verifier repeats both upstream traces.
The generic name savep comes from the two error templates at 0x44e417.
Both bodies check /dev/null first, then compare the last extension to
rmp via 0x159fca0. The case-insensitive match selects MessagePack.

In the hash specialization the store at 0x422f14f supplies 0x01000400
at serializer offset 8. The byte at +11 selects the map branch in
0x38c20b0. That path writes the names accounts_hash, contracts_hash
and storage_hash, calling 0x36c5b50 on each. The alternative passes a
two-space indent to 0x38c2230. The scalar specialization calls 0x3d517e0
for unsigned MessagePack or 0x4301950 for decimal digits with no final
newline. For both actual filenames the selected format is JSON.

After successful serialization 0x15020f0 prepares the parent. A nonzero
return skips 0x15024a0. Otherwise the latter receives the byte slice,
path and caller location. The two serialization errors pass through
0x422f670 and 0x422f740. Their display callbacks and the five-way
MessagePack error switch are checked separately.

## Reproduction and controls

From the repository root with cached locked crates and the existing
node115-db build prerequisites, run

```
bash research/work-items/RE-009-node115-checkpoint-savep/check.sh
```

See validation.txt for two offline runs and tool versions. The fixtures
compare 36 scalar files and five structured files to independent Python
encodings. These cover width transitions through u64::MAX, mixed case,
hidden files, trailing dots and nested suffixes. The probe exercises
both branches of the pinned anyhow formatter and two directory errors.
Its version-specific internal interface is confined to the probe.

The twelve complete FDEs span 2,860 bytes. Of these, 2,546 agree raw.
The four application bodies account for 1,956 bytes. Each of 86
four-byte PC-relative fields must have the expected kind, instruction
boundary, addend and destination. No other bytes are masked. Every
position is mutated in turn. records.json retains raw bodies, child
comparisons and references. rebuilt.hex concatenates live FUNC bodies
from the saved compiler objects. The decimal writer previously differed
at two non-relocation bytes in the standalone restore-height probe.
Compiling through both JSON entry points produces the matching body.
The pinned itoa version is a reproducer. The target path identifies
itoa/src/lib.rs at line 224, column 1 without establishing its version.

## Limits

bytes.rs is a fixture sink using a sibling temporary file, sync and
rename. The target uses a generated name and a move helper. The sink
does not establish durability or filesystem equivalence. Target and
fixture differ at 0x15020f0, 0x15024a0, 0x3d517e0 and 0x4232440.
Inner MessagePack record code, allocator, backtraces, transitive data,
unwind metadata, full storage coverage and ELF identity stay open.
