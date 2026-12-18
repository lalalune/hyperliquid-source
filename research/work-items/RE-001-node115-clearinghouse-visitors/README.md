# RE-001 #3929 · MessagePack visitors for Clearinghouses, PerpDexs and receipts

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d5a6896f49c7ed7a44b714426b53f4f2c17cec19. Risk, exchange and EVM allocations,
dependency vendored-crates. Which state records do these Vec visitors
consume? Static comparison of four empty-attribution
S3 rows. No first-party byte credit or gate change.

## Evidence

ELF VAs with exclusive ends. The direct-call scan verifies instruction
boundaries from each caller's FDE. At 0x1ac8a59 and 0x1ac963f the
caller loads the address 0x5f6d43 ("Clearinghouses") into rdx before
calls at 0x1ac8a70 and 0x1ac9646 to 0x17cf290. The former path sets
ecx to 14. The existing [global-votes](../RE-008-alt-global-votes/README.md)
match for 0x17cf290 uses UnvalidatedVec of RegisterTemplateArgs. That
generic label does not establish its node type.

| S3 index | Complete visitor | Call site | LSDA | Raw equal | Outside fields |
|---|---|---|---|---|---|
| 26140 | 0x2677f20..0x267816b | 0x1a3d157 | 0x22aa88 | 529/587 | 527/527 |
| 26187 | 0x267e240..0x267e55a | 0x17d7605 | 0x22b1e8 | 730/794 | 726/726 |
| 26204 | 0x2680850..0x2680aed | 0x17cf518 | 0x22b46c | 607/669 | 605/605 |
| 26250 | 0x26866a0..0x26869cd | 0x17cfb45 | 0x22ba74 | 749/813 | 745/745 |

### Clearinghouses

* The sequence path caps initial allocation at 809 rows (1 MiB divided
  by 1296, rounded down). Zero skips allocation. 0x268090e calls
  0x1beb080. Its references include user_states, oracle,
  total_non_bridge_deposit and isolated_oracle. Both paths use stride
  0x510. Growth via GOT 0x64e6118 reaches 0x43bd1d0, which passes
  alignment 8 and size 0x510 at 0x43bd1f5 and 0x43bd1fb.
* The extension path calls 0x2710060 and 0x27237e0 for visit_bytes
  and visit_i8. Its error descriptor at 0x641ccb0 agrees with the
  compiled 24 bytes and resolves through RELATIVE to the same 27 bytes
  at 0x5c8728 as the object's absolute relocation ("failed to fill
  whole buffer"). Both visitors reach 0x230f810 in row cleanup,
  0x26b3800 for the temporary and 0x26b6910 for Vec cleanup.
* The observations support Clearinghouse as the element. The
  [oracle-hip3-template](../RE-008-alt-oracle-hip3-template/README.md)
  schema yielded size 1392 in a separate release probe. Its precise
  field layout is unresolved. [probe.rs](probe.rs) uses a 1296-byte
  representative for the allocation, niche and nontrivial drop paths.
  Its fields and types are experimental. It cannot decode a real state
  record reliably.

### Sibling specializations

* At 0x1851c07 and 0x199d3a5 the parent readers load "PerpDexs"
  from 0x459810, passing length 8 to 0x17d6d50. Its extension visitor
  at 0x267e240 uses 512-byte copies and the same error descriptor.
  GOT 0x64e60c8 resolves to 0x43bc6e0, passing 8 and 512.
  0x230c6f0 and 0x26b1390 match the two PerpDex drops in
  [top-state-trackers](../RE-008-alt-top-state-trackers/README.md).
  0x26b5610 cleans up the vector. Its existing generic Bucket label
  does not identify this element.
* At 0x196a734 the archive reader references "receipts" (0x459188).
  Both calls from 0x1968f20 to 0x1a3cfa0 reach the same sequence
  visitor at 0x2677f20. It caps allocation at 26214 rows, calls
  0x1c49f40 at 0x2677fe5 and grows through 0x64e6068 to 0x5962770
  with alignment 8 and stride 40. The inner reader references tx_type
  and cumulative_gas_used. This supports the [ReceiptWire
  identification](../RE-002-node115-elf-rmp-action-readers/README.md).
  Its 0x2310540 and 0x26ae430 drops and the vector drop 0x26b3210
  remain separate. The real log cleanup calls table slot +32 at
  0x2310587. The probe models a dropping 80-byte element and makes
  no claim about that table or the inner serialization.

## Implementation and comparison

Rust 1.95.0, serde_core 1.0.229 VecVisitor::visit_seq with rmp-serde
1.3.0 SeqAccess and ExtDeserializer. [root.rs](root.rs) retains all four
monomorphizations by referencing a separate probe rlib. A single-crate
Clearinghouse trial produced direct RawVec growth calls where the node has indirect
calls, leaving 106 and 123 non-field differences respectively. The
separate crate restored these GOT references. Sixteen post-ThinLTO
probe objects are identical across two builds using the same locked
dependencies. No captured executable or probe runs.

Four complete STT_FUNC versus decoded .eh_frame ranges, zero raw-equal,
four relocation-qualified, zero unmatched. [bodies.bin](bodies.bin)
holds the unmodified compiler bodies. [census.json](census.json)
records all raw differences and the 65 four-byte PC32, PLT32 and
GOTPCREL fields from ELF RELA, each with addend -4. Each destination
is checked separately against the expected VA. LSDA bytes (64, 64,
72 and 64) and CFI programs agree allowing trailing zero DW_CFA_nop padding.
Controls reject a changed opcode, truncation, each redirected operand,
changed CFI and changed LSDA. Six other equal shapes (0x38a68e0,
0x58d3780, 0x3899fe0,
0x58c4080, 0x389d4a0, 0x58cbfb0) have different callees and receive
no credit here.

Operand checks establish these node destinations and symbol roles.
They do not prove a linked image. In particular, a single compiled
drop symbol occurs at sites with two distinct node drop bodies (1097
and 1095 bytes). Those helpers, the inner reader, allocation and error
functions, CIE/personality linkage, indirect callers and complete
component denominator remain outside this comparison. Next compare
the two drop layouts to locate the excess 96 bytes in the schema.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0 (LLVM 22.1.2). The script
builds the existing global-votes harness offline with its lockfile for
dependencies and invokes rustc with a no-op linker for both builds.
Exact options and input hashes are in census.json. See [offline.log](offline.log).

```sh
p=research/work-items/RE-001-node115-clearinghouse-visitors
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2677f20 --stop-address=0x267816b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x267e240 --stop-address=0x267e55a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2680850 --stop-address=0x2680aed artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x26866a0 --stop-address=0x26869cd artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --generate to refresh the report and compiler bytes, --register
for the vendored-crates shard, then make catalogue.
