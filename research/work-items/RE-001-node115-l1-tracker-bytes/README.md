# RE-001 #3929 · SubAccountTracker readers on a sequence of bytes

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Source and catalogue reference
`98d0f78a7f959328ee3a5d6ad99f937f9ea966dc`. Static only. No gate change.

## Evidence

Both gaps in the [typed vault inventory](../RE-001-node115-l1-votes/vaults.tsv)
are complete .text FDEs. Each has one direct caller and no non-GOT
pointer slot in the inherited graph. The first caller is MessagePack
any_inner in this build. The other caller is already compared as the
same specialization in a different build. Their registration owners
differ. Keep those allocations unchanged.

| Call PC | Called range | Length | Raw equal | Outside relocations |
|---|---|---:|---:|---:|
| 0x18c2c56 | 0x1811450..0x18117d7 | 903 | 813 | 811/811 |
| 0x4c0c1a4 | 0x47e8c70..0x47e8ff7 | 903 | 815 | 811/811 |

The first call operand at 0x18c1e80 + 3543 names visit_seq over
SeqDeserializer of Copied of slice Iter of u8. Each target refers twice
to a 40-byte description, through 0x641d340 and 0x6497d88 respectively.
Both say `struct SubAccountTracker with 2 elements`. The Expected tables
at 0x641ce90 and 0x64978f8 have the same method 0x5c4f180 at +24.
The invalid_length calls at operand offsets 68 and 397 pass 0 and 1.
The sequence counter overflow paths reference serde_core de/value.rs
1096:17. The table cleanup references hashbrown raw/mod.rs 2489:9
and 169:43. Path suffixes and coordinates agree, path prefixes differ.

At +121 and +296 the object calls two U8Deserializer specializations
for the insertion-ordered maps. Their unplaced bodies are identical.
Swapping those calls passes the text mask and fails the destination
check. The order is inferred from the symbols and the cleanup of the
first field on failure of the second. The loop steps 56 bytes per
outer bucket and 64 per row and releases the nested names. The Vec of
buckets and whole map cleanup at +864 and +885 match separate functions.
These strides agree with the [compact writer](../RE-009-i11359-compact-sub-account-tracker/README.md).
This failure path alone cannot prove the key types or the contents of
a valid map. Allocate the two derived readers to vaults in agreement
with the [owner ledger](../RE-001-i3925-vaults-owner-ledger/ledger.tsv).

## Implementation and comparison

Two clean builds of the MIT [combined harness](../RE-001-node115-foundation-seqmap-json-visitors/README.md)
produce the same [records](comparison.json). Retain one unlinked
[binary body](bodies.bin) for both starts. Each comparison excludes
only the four bytes of each object relocation with addend -4, eight
PC32, eight PLT32 and seven GOTPCREL. Check all destinations including
the allocator and panic GOT slots and the unwind PLT import. One bit
changed in each operand moves its target. Changes to the prologue,
length, bucket stride instruction and final indirect call fail outside
the mask. Both frames pass the repository unwind comparator including
eight LSDA sites apiece.

The [log](offline.log) gives length, raw equal, equal outside relocations,
relocation counts by type and checked LSDA sites. The 8,286-byte caller
and all ten distinct direct Rust helpers also match outside relocations.
They already have registrations. Their remaining operands, frames, the
second caller build, formatter implementation, allocator and panic code
in this link, placement and whole-ELF identity remain outside this proof.
An exploratory build of RE-008-alt-vault-oracle-meta at default CGUs
instead produced an 882-byte visitor, even after enabling allocator-api2.
The inner vector pointer was reloaded after releasing names. The combined
harness retains it. The precise cause of that optimization remains open.

## Proposed denominators

Apply [delta.tsv](delta.tsv) by start after the
[pretty writer delta](../RE-001-node115-l1-user-state/delta.tsv).
The other change is the upstream allocation of 0x3d987f0 to risk.
[Inventory replay](inventory.log) excludes 19 partial extents, counts
each FDE once and leaves the 13 distinct direct or GOT helpers with
their existing dependencies. The typed vault set of 200 now has 67 raw,
122 relocation-only and 11 open. It overlaps 178 of the 259 allocated
vault functions. These sets cannot be added.

| Component | Proposed | Raw | Relocation only | Different or extent | Open |
|---|---:|---:|---:|---:|---:|
| action-wire | 3892 | 769 | 3108 | 0 | 15 |
| action-dispatch | 675 | 29 | 582 | 3 | 61 |
| exchange | 714 | 247 | 459 | 0 | 8 |
| orderbook | 1095 | 248 | 843 | 0 | 4 |
| risk | 862 | 365 | 484 | 8 | 5 |
| assets | 682 | 120 | 558 | 0 | 4 |
| fees | 376 | 76 | 292 | 8 | 0 |
| vaults | 259 | 125 | 133 | 0 | 1 |
| Total | 8555 | 1979 | 6459 | 19 | 98 |

[Residuals](residual.tsv) include five content failures, fourteen
extent failures and the open addresses from both sets. A further 3614
reachable FDEs remain outside the allocation and known stops. Shared
ownership, indirect edges and table tails still prevent a final total.
Next check the open Vault decoder at 0x1aec430 in the combined build.

## Replay

From repository root on Linux x86-64 with pinned Git history, Python
3.12.3, Capstone 5.0.7 and pyelftools 0.33. The harness lock pins
rmp-serde 1.3.0, serde 1.0.229, indexmap 2.7.1 and hashbrown 0.15.2.
Rust 1.95.0 release ThinLTO, overflow checks enabled, 16 codegen units,
v0 symbols and no-op linker. No captured or built program runs.

```sh
p=research/work-items/RE-001-node115-l1-tracker-bytes
bash "$p/build.sh"
python3 "$p/tracker.py" >work/replay-tracker.log
cmp "$p/offline.log" work/replay-tracker.log
python3 "$p/inventory_tracker.py" >work/inventory-tracker.log
cmp "$p/inventory.log" work/inventory-tracker.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register_tracker.py"
make catalogue
python3 tools/byte_window_overlaps.py
python3 -m pytest -q tests/test_identity_readiness_115.py tests/test_component_denominators_115.py tests/test_action_dispatch_order_batch_and_validator_vote_115.py tests/test_vaults_mapped_inventory_115.py tests/test_foundation_json_harness_neighbours_115.py
make verify catalogue-check reproduce
```
