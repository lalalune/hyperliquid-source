# RE-009 #3910 · Storage keys shared by pinned reads and batch deletion

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1ea8993f74015a72e62f4db038bac89fd5754044`. Static offline work only.

## Question and observations

Which keys reach the unresolved 601-byte batch loop at 0x3d4c440?
The [mapped evidence](../RE-009-node115-storage-mapped-inventory/rocksdb_ffi_surface.tsv)
already associates it with writebatch_delete. The inventory leaves it bracketed.
The [prior EVM work](../RE-011-node115-storage-key-suffix/README.md)
established suffix order and left allocation, unwind and compiled comparison open.

| Direct caller site | Delete wrapper | Key builder | Pinned reader using that builder | Value decoder |
|---|---|---|---|---|
| 0x3c27b78 | 0x3d4c6a0 | 0x3d47d20 | 0x3d48700 | 0x3d48180 |
| 0x3c27ce8 | 0x3d4c310 | 0x3d48020 | 0x3d48970 | 0x3d48330 |
| 0x3c27ee9 | 0x3d4c440 | 0x3d47d20 | 0x3d48700 | 0x3d48180 |

The last caller sets up four words at rsp+0x50 before the call.
The loop advances by 0x60 at 0x3d4c4a0. A qword of 2 at record+0x38
takes the early exit at 0x3d4c4b8. The other path copies the first 56
bytes, passes them to 0x3d47d20 at 0x3d4c563 and concatenates with an
empty vector at 0x3d4c590. The delete call at 0x3d4c5bd resolves via
0x64e96b0 to 0x5d34ac0. After 0x3d56240 the count result selects
direct destruction on zero or 0x3d5eba0, which calls rocksdb_write via
0x64e6f78. The readers call 0x3d5e960, which reaches rocksdb_get_pinned.
The verifier checks decoded sites and local edges, including the count
branches, and checks 17 catalogue bindings against target body hashes.
Call lists in address order alone do not prove path feasibility.

## Reconstruction and comparison

[Independent Rust](key.rs) models a dynamic prefix and two payloads.
0x3d48020 copies 20 bytes. 0x3d47d20 takes 20 bytes at input+32 and
appends four byte-swapped limbs in reverse order, stored at output
offsets 20, 28, 36 and 44. Account and storage-slot keys are inferred
from these shapes and the [checkpoint decoders](../RE-009-node115-checkpoint-hash-batches/README.md).
Concrete prefix contents, original Rust types and exclusive component
ownership remain unproven. Es is conditional in the frozen tests.

| Target FDE | Target / object bytes | Paired instructions | Same instruction bytes | Bound calls |
|---|---:|---:|---:|---:|
| 0x3d48020..0x3d4817b | 347 / 351 | 90 | 63 | 15 |
| 0x3d47d20..0x3d47ebb | 411 / 415 | 106 | 89 | 14 |

Both exact extent comparisons fail. No new registerable byte windows.
The verifier pairs the three-instruction negative-length error block
with the target fallthrough and checks the inverted sign branch and
both successors. Only the short builder exchanges r12 and r13 in mov
and movups operands. Other non-control instructions require byte equality.
Branch destinations use the pairing. For calls only the four-byte object
RELA operand is resolved by role, checking opcode, addend, direct target
or GOT relocation and the unwind PLT import. FDE start, range and LSDA
pointers are read from .eh_frame using the indexed record addresses.
Each builder has two nonzero cleanup ranges. The verifier compares landing
pads at every call, without claiming identical CFI or LSDA bytes.
The existing 48-byte foundation twin 0x3d54580 also matches outside
two GOT operands, both now bound to _rjem_sdallocx at 0x635de30.
The concat target is the registered 0x3d9e820. Its eight calls are
checked separately. The allocator shim models the byte allocations in
the object probe only. Tests use the system allocator.

## Scope and limits

At the base, 126 of 176 mapped extents coincide with catalogue windows
(61,504 bytes). The other 50 total 66,453 bytes. This is a reconciliation
of two snapshots, with no claim of completeness. The two builders,
two pinned readers, get and write helpers and iterator cleanup in
[offline.log](offline.log) add seven distinct dependencies outside both
sets (2,651 bytes). These are review leads shared across components.
Keep identity false. Resolve the compiler layout difference and rebuild
the three wrappers next. Remaining gaps include the indirect destructor
at 0x3d4c511, iterator cleanup, error conversion, concrete prefix data,
transitive native dependencies, block readers and open/restore lifecycle.
No captured execution or whole-ELF comparison.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, Python 3.12.3. Commands below. The verifier
  runs rustc +1.95.0 -O -C overflow-checks=yes -C lto=fat --emit obj
  and a separate --test build. No link of the allocator probe is needed.
- Proof of change: both compiled comparisons above, 258 frozen rows with
  and without the example prefix, and a wire-order test. Changing the
  short allocation size or redirecting the long concat call to a valid
  drop function is rejected after digest verification on in-memory copies.
- Runtime logs: [compact offline replay](offline.log). The inventory
  intersection and catalogue labels reflect the checkout at replay time.

```sh
make doctor
make verify
p=research/work-items/RE-009-node115-whole-storage-proof
python3 "$p/verify.py" > work/whole-storage-replay.log
diff -u "$p/offline.log" work/whole-storage-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
