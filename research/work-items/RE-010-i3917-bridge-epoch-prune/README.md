# RE-010 #3917 · Pruning old validator-set rounds at 0x368a570

Bridge2, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF VAs. This packet compares the caller of the
[wave 7 split](../RE-011-i3917-bridge-fde-wave7/) on bdff2bb196.
The two complete bodies differ. No window, gate change or execution of
the captured node.

## Observations

The [validator-set decision](../RE-011-node115-bridge-identity-batch-17/)
at 0x44d7f10..0x44d83e2 stores the selected epoch from R13 at
0x44d80da. It adds 0xf0 to the owner pointer, passes the same epoch in
RDX and calls 0x368a570 at 0x44d8105. The callee has no direct source
location. Its FDE at 0x11eebc8 spans 0x368a570..0x368accc.

The callee passes the address of that epoch to 0x3cecbf0 at 0x368a5ad,
then replaces the four words at offset 0x18 with the returned map. It
allocates eight bytes per row from the displaced map, with overflow and
allocation failure paths to slot 0x64df498. The loop advances a ring
by 48 bytes per row or calls 0x390c0c0 and reads separate key and value
arrays from the tree node. The status test at 0x368a7db guards a lookup
in 64-byte rows. A second map at row offset 0x20 has 72-byte rows.
The call at 0x368aa26 or a ring pointer comparison tests for a first
element. A nonzero result branches to the trap at 0x368a612.
The row key goes into the result at 0x368a6d5 after cleanup.

## Comparison and interpretation

The existing Rust `prune_before` is built unchanged from the locked
wave 7 workspace with its default release profile, ThinLTO, 16 codegen
units, overflow checks and retained relocations. The earlier packet
targets the split and helper bodies with additional LLVM options.
This experiment tests the enclosing function. The Rust implementation
keeps epochs at or above the cutoff and returns the strictly older
keys in order. It models the second voter type as uninhabited. This
explains the trap in generated code. The first voter field is a layout
stand-in with two optional boxes. The complete type, source owner and
purpose of the caller's extra arguments remain open.

| Measure | Node | Rust |
| --- | ---: | ---: |
| Complete extent in bytes | 1884 | 1885 |
| Instructions including alignment | 430 | 430 |
| Non-NOP instructions | 421 | 421 |
| Branches / calls | 64 / 27 | 64 / 27 |
| Exception table bytes / ranges / protected calls | 112 / 17 / 15 | 112 / 17 / 15 |

The comparison uses the [tracker flow reader](../RE-010-i3917-bridge-finalized-flow/)
and [exception decoder](../RE-010-i3917-bridge-entry-unwind/).
Each branch must reach the corresponding non-NOP instruction index.
Each call opcode is compared separately from its four-byte displacement.
All 27 call operands have linked RELA records. The verifier checks
probe symbol families, target FDE starts, repeated destinations, GOT
resolutions and the two unwind imports. The ordered control and
exception boundaries agree. The three slice drops through 0x4532250
at 0x368ab99, 0x368aba4 and 0x368ac10 land at 0x368ac07, 0x368ac02
and 0x368ac34 respectively. The last call has action 1.

For ordinary instructions the verifier compares Capstone mnemonics
and operands without renaming registers. [records.json](records.json)
lists all 24 differing positions. Seven use RSI and RDI differently
during iterator construction from 0x368a64d. Eleven use RBX and R15
differently during cleanup from 0x368ab4f. At both 0x368abb3 and
0x368ac1f the node computes the allocation size then moves RBX to RDI.
The probe loads RDI from stack offset 0x58 before those two arithmetic
instructions. These two groups account for the last six differences.
The comparison retains both instruction streams without NOPs and the
full unmodified linked [probe](body.bin). There is no aligned byte
score or normalization credit for unequal extents.

Three callees differ in extent, in node / Rust order. They are the
deque destructor 0x458c2b0 (262 / 530), tree iterator step 0x37c6450
(316 / 178) and consuming iterator destructor 0x393a980 (1920 / 223).
The other callee extents do not establish byte equality. Data, vtables,
allocator, exception personality and integrated layout remain open.

## Reproduce

From the root on Linux x86-64 with rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and cached locked dependencies run

```sh
p=research/work-items/RE-010-i3917-bridge-epoch-prune
python3 -B "$p/check_prune.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x368a570 --stop-address=0x368accc artifacts/node/115/hl-node
```

Use `--write` to regenerate both records from two clean builds. Only
the authored tests run. Each scratch copy receives the tests after
the release binary has been read. They cover empty and wrapped rings,
trees around 31/32, absent and equal cutoffs and u64::MAX. These are
probe controls. The verifier also checks each instruction substitution
against the recorded difference list, an omission, every symbol
substitution and every landing pad redirect. See [offline.log](offline.log).

Next isolate which iterator drop specialization lets the compiler
retain the allocation pointer in RBX across both slice drops.
