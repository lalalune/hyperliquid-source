# RE-001 #3929 · Vault and SubAccountTracker JSON readers

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Static comparison. Catalogue and source reference
`48af202e8d82f5d7d87468d381d2b0ad1a7c62b4`. No gate requested.

## Evidence

The [two Vault map paths](../RE-001-node115-vault-map-27db300/README.md)
call 0x1ec1710 at 0x1dba7e1 and 0x1de66a3. Its sequence path calls
0x1d6e2e0 with operand at +5780 and its map code references
lockup_duration at 0x5d1e43 from +7554 and +8467. The Duration
specialization and all 14 signed dispatch arms match the object. Each
table word at 0x5d0cb0 is relative to the table base and resolves to an
instruction boundary. The expected description at 0x6420048 names
Vault with 13 elements. This independently supports the required field
found in the [MessagePack reader](../RE-001-node115-l1-vault-lockup/README.md).

The two calls into 0x1f368f0 are at 0x1d6de35 and 0x1d82213. Its
description at 0x6420478 names SubAccountTracker with two elements.
The ordered maps have different value types. The reader calls
0x1e37a20 at +961 and +1393 for the SubAccount vector and 0x1e31a30
at +1084 and +3072 for the user mapping. Both helpers match in the
same build. [inventory.log](inventory.log) checks the first path through
0x2b5fbb0, 0x1dcb4f0, 0x1e36fb0 and 0x2678bc0 to the SubAccount reader
at 0x1f70680. That row still gives 3956 vs 3958 bytes. Keep it open.
Neither new reader has a non-GOT pointer slot in this walk. Allocate
the inlined derives to vaults, retaining the shared map and sequence
helpers under their existing owners. The precise Rust types and original
build partition are inferred.

## Implementation and comparison

[build.sh](build.sh) uses the existing MIT [JSON harness](../RE-001-node115-state-json-readers/README.md)
with serde 1.0.229, hashbrown 0.15.2, indexmap 2.7.1 and serde_json
1.0.152. The exploratory 1.0.154 build at 12 library codegen units
matched both text bodies outside relocations but read.rs had line 597
instead of 570 at 0x64229e8. Following the
[bridge version comparison](../RE-011-i3917-bridge-event-json/README.md),
1.0.152 matches the observed 570 column 9 and both de.rs sites.
The verifier checks source suffixes, lines and columns. Path prefixes
and lengths differ. This does not identify the original crate revision.

| FDE | Raw equal | Outside relocations | Fields | LSDA sites |
|---|---:|---:|---:|---:|
| 0x1ec1710..0x1ec4453 | 10663/11587 | 10591/10591 | 249 | 68 |
| 0x1f368f0..0x1f37f1f | 5289/5679 | 5275/5275 | 101 | 39 |

Two clean builds agree on [comparison.json](comparison.json) and the
unplaced [object bodies](bodies.bin). Only the four bytes of each emitted
PC32 (128), PLT32 (165) or GOTPCREL (57) relocation are masked, addend
-4. [readers.py](readers.py) checks the actual destinations separately,
including the three Expected method slots, the GOT and the unwind PLT
entry. It checks the full unwind ranges and compares CFI and LSDA through
the repository comparator. Changing an operand passes the masked test
and moves its destination in all 350 trials. Three prologue bit flips
per reader fail. Restoring default_lockup gives a 11514-byte Vault body.
Changing user_to_sub_accounts to user_to_sub_accountX preserves the
tracker's qualified text but fails the referenced literal at +2020.

[helpers.tsv](helpers.tsv) lists 65 reader-to-helper pairs, deduplicated
by target within each reader. [helpers.json](helpers.json) retains the
compiler bodies and masks. Of 48 distinct functions, 43 match outside
relocations. The extents differ for 0x1d75420, 0x5c56b60, 0x1e3e040
and 0x2d62670. The jemalloc function at 0x635de30 is absent from the
Rust objects. No additional credit for these checks. Helper operands,
their unwind records, formatter implementations, final placement and
whole-ELF equivalence remain unresolved.

## Provisional denominator

Apply [delta.tsv](delta.tsv) by start after the
[writer inventory](../RE-001-node115-l1-subaccount-writers/README.md)
and filter to the eight owners below. The pinned catalogue replaces
registrations, retaining packet-only evidence and reopening withdrawn
comparisons. Nineteen partial extents are excluded. Count a distinct
FDE once even when several paths reach it or the compiler emits twins.

| Allocation | Proposed | Raw | Relocation only | Failed | Open |
|---|---:|---:|---:|---:|---:|
| action-wire | 3891 | 769 | 3107 | 0 | 15 |
| action-dispatch | 673 | 29 | 580 | 3 | 61 |
| exchange | 712 | 247 | 457 | 0 | 8 |
| orderbook | 1096 | 248 | 844 | 0 | 4 |
| risk | 860 | 365 | 483 | 7 | 5 |
| assets | 682 | 120 | 558 | 0 | 4 |
| fees | 369 | 76 | 290 | 3 | 0 |
| vaults | 255 | 125 | 129 | 0 | 1 |
| Total | 8538 | 1979 | 6448 | 13 | 98 |

The [typed vaults proposal](../RE-001-node115-l1-votes/vaults.tsv)
remains 200, with 67 raw, 118 relocation-only and 15 open. It overlaps
174 of the 255 vaults allocations. [residual.tsv](residual.tsv) lists
the union of the 111 allocation gaps and 15 typed gaps, sharing
0x366a620. Nine failures differ in extent and four in byte content.
The inherited graph still reaches 3644 other FDEs, including uncertain
table tails. Ownership of these, earlier placed and shared-source
claims and dynamic dispatch remain open. Next check why the row at
0x1f70680 emits a different unwind cleanup at +3914.

## Replay

Linux x86-64, rustc 1.95.0, release ThinLTO, overflow checks enabled,
12 codegen units for alt_state_decode. Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33. Run at repository root with the pinned Git history.
No captured program or probe executed.

```sh
p=research/work-items/RE-001-node115-l1-vault-json
bash "$p/build.sh"
python3 "$p/readers.py" >work/readers-json.log
cmp "$p/offline.log" work/readers-json.log
python3 "$p/helpers.py" >work/helpers-json.log
cmp "$p/helpers.log" work/helpers-json.log
python3 "$p/inventory_json.py" >work/inventory-json.log
cmp "$p/inventory.log" work/inventory-json.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register_json.py"
make catalogue
python3 tools/byte_window_overlaps.py
python3 -m pytest -q tests/test_identity_readiness_115.py tests/test_component_denominators_115.py tests/test_action_dispatch_order_batch_and_validator_vote_115.py
make verify catalogue-check reproduce
```
