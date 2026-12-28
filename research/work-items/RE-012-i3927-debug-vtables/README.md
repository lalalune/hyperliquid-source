# RE-012 #3927 runtime Debug vtables

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis of the ten unregistered trait objects referenced by two
NodeError formatters and the GossipConfigInner formatter. The baseline
[relocation audit](../RE-012-i3927-relocation-audit/README.md) at 041840c8b72
left 34 addresses in .data.rel.ro without windows. The question is whether
the compiler objects reproduce the tables and identify the loader slots.

## Results

[The shard](../../data-windows/fp-node-runtime-debug-vtables.json) contains ten
disjoint 32-byte tables. All 320 file bytes match the compiler objects.
The ELF stores 11 pointers as zero words. Their 88 bytes have separate
R_X86_64_RELATIVE addends. The remaining 232 bytes agree without any mask.
The [records](records.json) include the caller operands, pointer targets,
method comparisons and original discrepancies. No code window is added.

| Role | Table addresses | Method destinations |
| --- | --- | --- |
| L1Hash | 0x64ab130, 0x64b93c8 | 0x564b200, 0x5a8aed0 |
| Reference to L1Hash | 0x64ab150, 0x64b8418 | 0x57d1030 |
| AbciDigest | 0x64ab170, 0x64b93e8 | 0x56599b0, 0x5aaa250 |
| Reference to AbciDigest | 0x64ab190, 0x64b9408 | 0x53d55c0 |
| String | 0x64ab1b0 | 0x543c630 and drop 0x5631720 |
| Chain | 0x64ab570 | 0x564d360 |

The value tables for the two 32-byte wrappers point to separate copies of
their formatters. The reference tables have size and alignment eight and
share a formatter across callers. The String drop function tests capacity,
reads the allocation pointer and reaches 0x635de30 via slot 0x64df4a0.
The corresponding formatter reads the pointer and length and reaches
0x1689750 via 0x64df700. These observations are consistent with String.
The same cleanup code can serve other layouts.

## Build and limits

[verify.py](verify.py) rebuilds the embedded Rust of the [transport and runtime
probe](../RE-005-node115-transport-runtime-logic-byte-matches/README.md)
with rustc 1.95.0, edition 2021, ThinLTO, 16 codegen units, optimization
level 3, overflow checks and saved objects. It uses the [L1Hash formatter](../RE-009-node115-storage-abci-jemalloc-thinlto-byte-matches/verify.py)
and the existing [allocator ABI shim](../RE-012-i3927-node-runtime-dec24-wave10/harness/src/jem_shim.rs).
The link permits unresolved allocator symbols for object inspection only.
Neither the temporary link output nor the captured binary is executed.

The unplaced caller hashes must equal those in the RE-005 records. Each
selected PC32 reference must lead to one complete compiler table section.
The verifier follows every absolute object relocation to the compiled
function. It checks the corresponding #115 pointer against .rela.dyn,
including the absence of additional slots. Method comparisons require one
complete FDE and exclude only the four-byte fields the compiler marked.

- The original H256B stand-in missed the printed name length. Using
  AbciDigest with an array payload reproduces the immediate formatter
  bodies. Their two internal calls reach 0x57d1260 in #115. The array
  helper in this probe differs from the nested hexadecimal display
  operation. Using HexInner for both wrappers instead produces a 330-byte
  reference formatter against 296. These are layout and immediate code
  comparisons. Full helper equivalence remains open.
- The ordinary allocator build produces a 17-byte drop body against 21.
  The shim produces 21 and matches outside the allocator operand.
- The transport build of Chain uses a relative string table. It matches
  only 19 of 36 bytes outside fields. Its compiler relocations yield the
  same ordered names as #115. The [separate chain build](../RE-015-node115-chain-debug-564d360/README.md)
  supplies the 36 of 36 comparison, rechecked against both name tables.
  The discrepancy in the transport build remains in the records.

The new tables leave 24 uncovered .data.rel.ro addresses and five .data
addresses. The 853 caller comparisons are unchanged. No gate changes.

## Evidence

Change types: non-ui

Test results: Linux x86-64, baseline 041840c8b72 with this shard. Two
builds reproduced the packet. All 320 changed byte positions and 33
omitted, displaced or substituted loader fields were rejected.

Proof of change: The [previous report](../RE-012-i3927-runtime-read-only/offline.log)
had 469 of 503 .data.rel.ro addresses covered. The [new run](offline.log)
has 479 of 503.

Runtime logs: [Offline compiler comparisons, negative results and audit](offline.log).

```sh
P=research/work-items/RE-012-i3927-debug-vtables
python3 -B "$P/verify.py"
python3 -B -m unittest -v tests.test_node_runtime_debug_vtables_115
python3 -B research/work-items/RE-012-i3927-relocation-audit/verify.py --list
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
