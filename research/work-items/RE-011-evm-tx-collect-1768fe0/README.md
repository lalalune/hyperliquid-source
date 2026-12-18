# RE-011 #3918 | Reth115 MessagePack block, transaction collect and cleanup

Component `evm`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 98827506961288d8db81c904c03a5038cb9adc07. Static analysis only.
How does the MessagePack wrapper serialize a block and clean up temporary
transactions around the forward conversion at 0x176b890?

## Evidence

ELF VAs, exclusive ends. Each range is a full .eh_frame FDE matched to a
post-ThinLTO STT_FUNC. The caller column gives direct call sites in the
serialization, block or collect path. The full E8 scan in census.json includes other leads.

| Start | End | Caller | Model | Raw equal | Relocations | LSDA bytes |
|---|---|---|---|---:|---:|---:|
| 0x1768fe0 | 0x1769253 | 0x176b952 | alloc in-place collect | 567/627 | 15 | 72 |
| 0x1768aa0 | 0x1768b5e | 0x1769237 | prefix plus allocation guard | 170/190 | 6 | 28 |
| 0x4212b50 | 0x4212c4d | 0x434b1c8, 0x43cbabe | MessagePack block wrapper | 210/253 | 12 | 48 |
| 0x4232520 | 0x4232570 | 0x4212c3a | sealed wire block drop, existing | 70/80 | 4 | 28 |
| 0x4232570 | 0x423271d | 0x4212c07, 0x4212c27, 0x423255d | wire body drop | 381/429 | 13 | 48 |
| 0x1768680 | 0x1768aa0 | 0x1769143, 0x176921f | signed transaction drop, existing | 916/1056 | 35 | 104 |
| 0x1768f50 | 0x1768fd7 | 0x17691f1 | prefix guard, existing | 119/135 | 4 | 24 |
| 0x1768cd0 | 0x1768f4d | 0x1768ad0, 0x1768b2f, 0x1768f90, 0x1768fbf | wire transaction drop, existing | 605/637 | 8 | absent |

Only row 5 adds coverage, 429 rust-core bytes with 381 raw equal.
Row 3 independently checks node115-evm-blockwrap-4212b50 from
fcb81d6a98. Both are relocation-qualified. All 582 bytes outside
25 four-byte fields agree. Rows 1 and 2 independently reproduce the
object text already registered by RE-011-node115-evm-signed-list-1768fe0
in e0453c92b9. Their existing owners remain in place.
The only text masks are GOTPCREL, PC32 and PLT32 object
relocations with addend -4. The 80-byte sealed drop is a cross-check of node115-harness-rematch-03-4232520.
The last three rows already
have owners. During rebase 166a594cb0 registered 0x1768680 as
`node115-xcopy-1768680`, a copy of 0x176fa90. We keep the independent
build as a cross-check alongside `node115-i3929-hse2-1768f50` and
`node115-alt-decode4-1768cd0`. These three checks include PC32 fields
for data references where present.

### Observations

* At 0x4212b6d the wrapper calls 0x430aad0 then converts through slot
  0x64e22d0 at 0x4212b78 (RELATIVE to 0x176b890). It passes count 1 to
  0x3d4f6d0. Only tag 2 proceeds to write the seven bytes Reth115
  (0x7c8b3a) through 0x41c6110. Again only tag 2 proceeds to 0x44eeea0.
  The two earlier failures converge at 0x4212bd3 with the high bit set
  in the output word. Normal and error paths both drop the temporary
  header through vtable slot +0x20 and body at +0x320. Unwind while
  writing invokes 0x4232520. Unwind during header drop reaches 0x4232570.
* The body drop iterates 304-byte transactions via 0x3d8e650, then
  768-byte ommers with indirect Bytes drops and optional 48-byte
  withdrawal rows. Its cleanup calls 0x4234030 and 0x4234000. All three
  direct helpers have separate registrations, excluded here.

* The loop at 0x1769050 copies 336 bytes and advances the source cursor
  before calling through 0x64e22c0 (RELATIVE to 0x176a1f0). At 0x176908c
  it copies 304 bytes to the output cursor and advances that cursor.
  Equal input cursors skip the loop at 0x1769034. The capacity computation
  uses the old allocation in bytes divided by 304. Zero capacity or exact
  divisibility skips resizing at 0x1769167. The realloc call at 0x1769195
  branches on null to the allocation error path with alignment 16.
* The landing pad at 0x17691e9 calls the prefix-only guard. The other
  cleanup path drains remaining source elements and calls 0x1768aa0.
  Both reach the iterator drop at 0x1769240. See the matching raw LSDA
  and frame programs in census.json. FDE comparisons exclude CIE offsets,
  initial PCs and LSDA pointers, checking the function/exception table
  section relocations and target FDE associations separately.
* At 0x1768692 unsigned tags above 3 bypass the four-entry jump table.
  All four PC32 table entries at 0x481350 resolve to the rebuilt label
  offsets. The same check holds for the wire table at 0x481360.
  The raw object tables are unrelocated zeros, retained as unequal
  literals in the comparison. The invalid Once state text at 0x481370
  and location at 0x6410468 match, including the filename via RELATIVE
  to 0x442e47 (rustc futex.rs line 91 column 18).
* census.json includes target and source hashes, relocation records,
  resolved symbol destinations per function and dynamic slot bindings.
  The byte evidence in bodies.bin is from the compiler objects only.

### Inference and limits

The wrapper fits a MessagePack single-entry map around an owned
conversion of a cloned block. The map writer uses 0x80, 0xde and 0xdf
and the key writer uses fixstr/str8 markers. See also
RE-009-abci-state-export-115 and RE-002-node115-rmp-encode-link.
wire.rs uses rmp 0.8.15 and rmp-serde 1.3.0 error layouts. The local
adapters model call boundaries only. Clone, key, map and nested writer
remain external Rust declarations. The names and exact writer layout
are inferred. This is an object comparison with no linked serializer.
Dropping the borrowed wrap scope and exporting each adapter gave a
304-byte wrapper in a single-CGU trial. Without a separate use of
the withdrawal drop symbol a 16-CGU trial inlined its cold call and
produced a 446-byte body drop. Retaining that symbol by address gives
the 429-byte extent, without asserting the original cause of retention.

The forward path fits a shrinking Vec map. Two guards have different
ownership obligations after source buffer handoff. The signed drop fits
five signed envelopes with a OnceLock hash per envelope and a nested
136-byte authorization on the node side. An earlier flat 128-byte
authorization model produced a 1,049-byte drop, missing the scale by
136 in the fifth arm. The wire representation retains a 128-byte stride.
The model uses the field order from RE-011-alt-evm-decoders and reuses
the MIT header and Bytes model from RE-011-node115-evm-block-node-176cc20.

This constrains only fields observable in these functions. Shorter
912/470-byte CGU variants are recorded and excluded. In particular the
collect object's local drop reference and the full 1,056-byte drop come
from different CGUs. Binding to the same target VA does not establish
the original linker selection. No equivalence claim for the element
conversions, the iterator destructor at 0x1768b60, Bytes vtable methods,
allocator, panic helpers, CIE/personality or complete ELF. See RE-011-evm-tx-wire-176a1f0 for the element comparison.
Next recover the nested writer 0x44eeea0.
The component denominator and identity gate stay open.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0.
Run from the repository root. The script copies the existing 0x176cc20
harness and locked dependencies into work/, substitutes transactions.rs
for the rethp layout model, then runs cargo +1.95.0 rustc --release
--offline --locked with the copied manifest, isolated target directory
and -Csave-temps. The profile uses ThinLTO, opt-level 3, overflow checks,
16 CGUs and tikv-jemallocator. At most five build jobs. No node execution.
The same script selects only the locked rmp and rmp-serde packages from
RE-011-node115-bridge-identity-batch-13 and compiles wire.rs via
rustc +1.95.0 --edition=2021 --crate-type=bin --emit=obj -Copt-level=3
-Coverflow-checks=y -Ccodegen-units=16 -Clto=thin. See writer() for the
five --extern paths. No executable is linked for that step.

```sh
D=research/work-items/RE-011-evm-tx-collect-1768fe0
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1768680 --stop-address=0x1769253 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x176b890 --stop-address=0x176ba5f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4212b50 --stop-address=0x4212c4d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4232520 --stop-address=0x423271d artifacts/node/115/hl-node
python3 -B "$D/census.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Two separate target directories gave identical body bytes. offline.log
retains the check output including short/long extents, changed opcode,
missing relocation and overlapping relocation controls. A rebuilt Reth116
control retains the entire text match but fails the key check.
To regenerate
the packet and register only the wire body drop, run
`python3 -B "$D/census.py" --write --register` followed by `make catalogue`.
The repository registrar validates the delta and updates evidence pins.
Only the wire body drop moves from inline staging to the rust-core shard.
