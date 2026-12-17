# RE-009 #3910 · Storage hash root cleanup and lower buffered writer

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 2d65fbbc2e. Addresses are linked ELF virtual addresses. Static only.

## Evidence

The [two upper builders](../RE-009-i3910-storage-exchange-abci-hash-wave3/)
share cleanup. Direct calls at 0x4e34c25 and 0x4e355e5 and their unwind
counterparts 0x4e34cc8 and 0x4e35688 reach 0x4e51090. Calls at 0x4e34cb9
and 0x4e35679 target 0x4e51aa0. Each pair of callers contributes only one
callee extent.

| Function | FDE | LSDA | Unplaced raw equal | Outside fields | Placed raw equal |
| --- | --- | --- | ---: | ---: | ---: |
| Root 0x4e51090..0x4e511bc | 0x1305358 | 0x37e6fc | 266 | 264/264 | 300/300 |
| Optional child 0x5b269c0..0x5b26afc | 0x13b94c8 | 0x3f3c98 | 295 | 280/280 | 316/316 |
| Reduction 0x4e51aa0..0x4e51b71 | 0x13056ac | 0x37e84c | 187 | 185/185 | 209/209 |
| Lower writer 0x23378b0..0x2337a0c | 0x10f9918 | 0x210e14 | 293 | 292/292 | 348/348 |

Only the 348-byte rust-std writer is new to the registry. At b05d9547d5,
the root and child already have node115-dcopy-4e51090 and node115-dcopy-5b269c0
records. The reduction has node115-xcopy-4e51aa0. We retain the independent
placed comparisons and unwind checks for those three without registering
another copy. No first-party credit or gate change.

### Interpretation and placement

The [lower root probe](../RE-009-i3910-a-root-release/) uses the actual
SnapshotRoot with a buffered BLAKE3 sink. The 24-byte optional children
are dropped via 0x5b269c0 at 0x4e510fd and 0x4e5118c. That routine recurses
at 0x5b26a4d and 0x5b26acc. To locate the pair independently of the root
call operands, the check selects the unique 260-byte FDE with a +0x37
reference to the BLAKE3 update slot 0x64df510. The unique 316-byte FDE
with a +0x3d reference to that writer locates the child. The lengths and
offsets are observed selectors, not predictions of a compiler configuration.
At 0x582c359 the writer calls rbp. The preceding RIP load, two Rust slice
Locations, memmove, BufGuard and unwind references bind nine fields to the
lower writer's previously identified destinations. The upper writer differs
from the 350-byte probe. Its shorter CFG lacks the separate WriteZero and
io::Error path. No writer equivalence is inferred at 0x582c300.

For the 48-byte reduction rows the [reduction probe](../RE-009-node115-abci-reduction-placement/)
uses the real ReductionNode. The nearest previously placed row is 0x5b26420.
The check compares that row in full before assigning it to both calls.

The lower writer was previously 350 versus 348 bytes. Holding its dependent
rlibs fixed and compiling the probe crate at opt-level 2 instead of 3
reproduces its complete FDE. This identifies a working build setting only.
The calls from 0x26b16d0 and 0x23128d0 and the 14 bindings already documented
by the lower probe supply its destinations. The +0xd0 data reference and
+0xdf error cleanup use section symbols. The checker resolves each section
offset before placement and checks the string data or function symbol.
The remaining allocator, cleanup and unwind slots come from the lower packet.

[census.json](census.json) keeps linked Rust bytes before placement, every
.rela.text record and addend, source and target assignments and raw difference
offsets. Each four-byte field uses S + A - P after subtracting the local
section bias where applicable. No target instruction bytes are copied.
[bodies.bin](bodies.bin) stores placed bytes with no masks. Extents use both
STT_FUNC and actual FDE ranges. CFI instructions after the augmentation
match excluding trailing zero padding. LSDA bytes through the type table
base match. Target CIE 0x103d604 and personality slot 0x64efa28 are checked.
No full .eh_frame layout, native linker, remaining helper bodies, vtables,
or component-wide denominator are claimed.

## Reproduce

From repository root on Linux x86-64, Python 3.12 and rustc 1.95.0
(59807616e). Use two fresh output trees per locked Cargo probe. ThinLTO,
checked overflow, opt-level 3, 16 root or 256 reduction codegen units.
[build.sh](build.sh) includes the separate level-2 writer build and retains
linker relocations. No captured or reconstructed executable is invoked.

```sh
d=research/work-items/RE-009-i3910-upper-root-drops
bash "$d/build.sh"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_storage_exchange_abci_hash_wave3_115 tests.test_abci_reduction_placement_115
```

[offline.log](offline.log) records both runs. Moving each of 38 operands
one byte still passes relocation masking and fails raw equality. Shifting
either way and flipping one bit at every byte also fail. To refresh the
packet use `python3 -B "$d/census.py" a --write` and verify tree b. Registration
uses `python3 -B "$d/census.py" b --register` followed by `make catalogue`.
The census registrar checks overlaps and only this delta moves into the
storage shard. Next isolate why the upper writer loses the WriteZero path.
