# RE-009 #3923 · OH row at 0x4e1a9b0

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3e98495f63. Can one Rust trait implementation reproduce all three
function slots and the descriptor for the 40-byte OH row? One new
first-party abci visitor comparison. No helper, data or gate credit.

## Observations

The [OH projection](../RE-009-node115-rmp-oh-time-stream/README.md)
ties Exchange slot 52 to the deque walker at ELF VA 0x57b9ea0.
Its LEA at 0x57b9f9d selects 0x64b0310. The table contains size 40,
alignment 8 and three RELATIVE relocations. [census.json](census.json)
has the file bytes, targets, operand bytes, FDE and unwind records.

| Offset | Target | Role inferred | Complete bytes | Result outside relocation fields |
|---|---|---|---:|---|
| 0 | 0x57e5a60 | Row drop | 30 | equal |
| 24 | 0x4e1a9b0 | Row visit | 348 | equal |
| 32 | 0x4e1a960 | Two children | 77 | equal |

The visitor ends at 0x4e1ab0c exclusive. It returns 1 for the leaf
niche and 3 for a child count other than two. An empty first slot
takes the constructor through 0x64df4f8. The time visitor through
0x64df5a0 receives the row base. Any result other than 4 returns
immediately. An empty second slot gets one child initialized to None.
The nested check requires a branch of length one. The input at +16
then goes to 0x3d66de0 on an absent child and 0x3d6b420 for the visit.
The old option is dropped at 0x4e1aab4. Both normal and exceptional
paths install the replacement. The LSDA maps offsets [257,265) to 323.

At 0x3d6b4b6 the vector advances by 96 bytes. Descriptor references
at 0x3d6b495 and 0x3d6b518 bind the triple and count visits, followed
by 0x41ae280. See the [compact OH checks](../RE-009-i11359-compact-oh/README.md)
for the nested record. The actual names and meaning of the two words
in each triple element remain open.

## Implementation and comparison

[row.rs](row.rs) uses the repository MIT [leaf model](../RE-009-node115-abci-root-node-drop/probe.rs)
and [list pattern](../RE-002-node115-elf-root-lists/lists.rs).
The boxed writer is a layout stand-in. Time and payload fields model
storage widths. The time, triple and count operations remain external.
The two-element trait loop preserves a temporary for the singleton
allocation. The outer replacement discards only a known None. The
inner ordinary assignment retains the out-of-line drop. These are
compiler observations and source hypotheses.

The verifier follows the coercion in as_item through a PC32 relocation
to the object table. Its 40 file bytes match, including zero pointer
placeholders. Each of its three R_X86_64_64 relocations with addend
zero locates a complete local STT_FUNC. Each matches the corresponding
target body outside emitted fields. Swapping visit and create fails
even with identical table bytes. Changing one bit at each of the 40
offsets also fails. No claim of equal relocation encodings.

The two builds produce the same [unplaced visitor](bodies.bin).
316/348 bytes equal raw, 316/316 outside four GOTPCREL and four PLT32
four-byte fields with addend -4. Their offsets are 73, 105, 137, 253,
261, 289, 319 and 344. The single FDE hit is 0x4e1a9b0. Applying the
observed bindings in scratch recovers the target. Swapping constructor
and vector visit passes masking but fails placement. A one-bit change
at every byte position fails placement. The complete unwind comparison
passes with rust_eh_personality bound to 0x5cad7b0. Two nested slots
yield 352 bytes, reversed field order 344 and a different child-count
error 348. All three fail.

The same build also matches the constructor at 0x3d66de0 and option
drop at 0x41c70d0 outside relocation fields. All four helper controls
that match have equal frame records and existing registrations.
The deeper vector visitor has the right 402-byte length and frame
but different growth and allocation calls. Its group has 311 bytes
against 347. These failures remain even though separate builds in the
registry cover the callees. Next test whether sharing the Vec growth
instantiation across crates can preserve the parent and both deeper
helpers in one build. Full data, transitive calls, ownership and linked
ELF identity remain open.

## Reproduce

At repository root on Linux x86-64 with Python 3.12, pyelftools 0.33
and the repository analysis dependencies. The verifier uses the
locked offline allocator dependencies of src/node115-risk-spot-keyed-refresh.
Rust 1.95.0, edition 2024, opt-level 3, overflow checks on, PIE, ThinLTO,
eight CGUs, import limit 1000, threshold 225 and instruction cost 5.
Post-LTO objects only, linker disabled. No target execution.
[Offline output](offline.log) includes tool versions and hashes.

```sh
d=research/work-items/RE-009-abci-oh-row
rustfmt +1.95.0 --edition 2024 --check "$d/row.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/oh-replay148.log
cmp "$d/offline.log" work/oh-replay148.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-i11359-compact-oh/check.py
python3 -B -m unittest tests.test_register_census_delta tests.test_abci_vtable_census_115
objdump -d -Mintel --start-address=0x4e1a9b0 --stop-address=0x4e1ab0c artifacts/node/115/hl-node
```

Use --write to regenerate the saved records. The window is registered in `research/byte-windows/abci-keys-rows-clones.json`.
