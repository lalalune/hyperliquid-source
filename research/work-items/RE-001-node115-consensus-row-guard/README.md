# RE-001 #3929 · What does the cleanup at 0x27755c0 destroy?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout a9c635cb0c. Both S3 residual rows had empty attribution
and no registered overlap. Static comparison only. No gate change.

## Observations

All addresses below are ELF VAs. The half-open bounds come from decoded
.eh_frame records. Each independent STT_FUNC fills its own text section.

| Extent | Compiler symbol role | Import limit | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: | ---: |
| 0x27755c0..0x2775637 | drop_in_place of alloc InPlaceDrop<Row> | 35 | 107/119 | 103/103 |
| 0x27807e0..0x2780900 | core drop_in_place of Row | 65 | 252/288 | 252/252 |

* The loop at 0x2705af0 copies 0x1b0 bytes at 0x2705b7d..0x2705b9a
  and advances by that stride. Its unwind path loads two pointers and
  calls the guard at 0x27062ad. The guard subtracts the pointers,
  shifts by four and multiplies by 0x84bda12f684bda13. This divides
  an exact multiple of 432 by 16 and then by 27. Equal pointers skip
  the drop. Both normal and unwinding loops step 432 bytes and call
  the row at 0x27755f0 and 0x277561f. The other direct callers are
  0x2828520 and 0x282856f in the registered 432-byte IntoIter drop.
* At 0x27807ec the capacity at +24 has a high-bit sentinel tested
  by NEG/JO. Nonempty storage frees 32 bytes per capacity unit.
  The present path drops the parent at +48 through 0x2780350.
  Unlike the optional part, the vector at +0 is always processed,
  including via 0x2776e90 if the parent panics. Entries step by 40.
  The first locked decrement is through the pointer at entry +32.
  The last strong reference calls through 0x64e4cb8 to 0x5a8e7c0.
* The same limit-65 build reproduces Vec<Entry> cleanup at 0x2776e90
  (236/256 raw) and Arc::drop_slow at 0x5a8e7c0 (51/57 raw), with
  all other bytes equal outside five and two fields respectively.
  Both are already registered. The latter frees a byte buffer and
  decrements the weak count before freeing a 40-byte allocation.

## Inference and attribution

[probe.rs](probe.rs) adapts the MIT layout carriers in
RE-008-node115-consensus-writer-depth/cleanup.rs. The existing
0x2780350 twin of consensus Parent at 0x4f34080, block hash vector
stride, and shared byte-entry drop graph support a consensus research
allocation. The model uses Option<Block>, Vec<Entry> and 32 opaque
bytes. The destructor does not establish the opaque fields or type
names. The collection callback only instantiates the guard. Its
behavior and the full transformation in 0x2705af0 remain open.
The guard is charged to rust-alloc like 0x2775b70, the row glue to
rust-core. Neither adds first-party bytes.

## Comparison and controls

[census.json](census.json) records target and source hashes, all 13
root operands, caller bytes, FDEs, LSDA bytes, object symbols and
difference offsets. [bodies.bin](bodies.bin) concatenates untouched
compiler sections in record, helper and negative order. Only four-byte
R_X86_64_PLT32 and GOTPCREL fields with addend -4 are masked.
The verifier separately checks their destinations, RELATIVE bindings
and the _Unwind_Resume PLT import. Each root matches just one decoded
FDE under its mask. CFI programs agree apart from trailing zero NOP
padding and exception tables agree byte for byte. A one-bit opcode
change, truncation, each redirected operand, a changed CFI instruction
and a changed LSDA are rejected. Widening the opaque tail by eight
bytes keeps the row body identical but produces 11 non-field differences
in the same-length guard. Thus the guard independently constrains stride.

The two compiler import limits are probe settings. The guard build has
a 411-byte local row instead of 288. The row build has a 277-byte
local Parent instead of 443. These are separate qualified comparisons.
No combined link, CIE/personality, allocator or panic implementation,
indirect caller, vtable, whole dependency or ELF identity is claimed.
Next reproduce the 443-byte parent with its own local callees and
check whether the guard and row can agree under one import policy.

## Reproduce

Run from repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0 (59807616e, LLVM 22.1.2).
The script builds tikv-jemallocator 0.6.0 from the locked offline
upper-struct-drop-glue harness, then compares two object builds per
configuration. The commands use 16 codegen units, PIC, checked overflow
and opt-level 3. No captured code or probe is executed.

```sh
p=research/work-items/RE-001-node115-consensus-row-guard
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27755c0 --stop-address=0x2775637 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x27807e0 --stop-address=0x2780900 artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

[offline.log](offline.log) contains the focused replay output.
Use `--generate` to refresh the packet and `--register` to register
through register_census_delta and move each row to its dependency
shard. Run `make catalogue` after registration.

2026-12-23 owner fix (RE-002-node115-core-owner-corrections-4): the core::ptr::drop_in_place glue window(s) 0x27755c0 (now in dep-rust-core-02.json, written by census.py --register) are now tagged dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core). The other windows of this packet keep their tags. No extent, body, relocation, label or count changed.
