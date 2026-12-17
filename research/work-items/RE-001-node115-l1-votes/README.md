# RE-001 #3929 · Deposit vote callers, vault seeds and the eight L1 inventories

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Catalogue and function owner review
at `b7fb7a07e17100fcde8a42fc8f0ef85c947f6a77`. Static analysis only.
No new registry entries or gate changes.

## What the six entry points share

[summary.json](summary.json) gives the twelve E8 sites with bytes and
caller FDEs, direct and data edges, panic Locations and prior owner leads.
Each row below has two callers per handler, the common router and one
wrapper specific to that handler. Neither handler has an observed non-GOT
data slot. The credit path has an additional caller in each case.

| Router | Key handler | Address handler | Credit helper | Additional caller |
|---|---|---|---|---|
| 0x2bdbaa0 | 0x283cc50 | 0x285eb90 | 0x2c00e90 | 0x2beecd0 |
| 0x55f99b0 | 0x5869820 | 0x58c32f0 | 0x54ee070 | 0x54cae80 |
| 0x55faa80 | 0x5869b50 | 0x58c2f60 | 0x54ee690 | 0x54ca6b0 |

All six call through 0x64e6a30 to 0x44d6400..0x44d667c. These are
its only observed incoming graph edges. Its four direct targets split
between two bridge and two alloc registrations. The three credit helpers
are the only observed callers of 0x44d6680..0x44d69e7. Each references
both candidate tables at 0x648c598 and 0x648c5f8, including method pointers
to 0x43cce10 and 0x46ef6d0 and a drop pointer to 0x44e0810. Referencing a
table does not prove which methods execute.

I treat those five shared functions as a boundary for dispatch, consistent
with [deposit voting](../RE-011-node115-bridge-deposit-votes/README.md)
and [crediting](../RE-011-node115-bridge-deposit-credit/README.md).
The earlier dex-registry leads for all three credit helpers and foundation
lead for 0x44d6680 use Locations. The helpers reference both quantity and
clearinghouse paths, and 0x44d6680 references L1Map and quantities.
Inlined operations could account for those references. The exact source
owners remain open. The staking lookup at 0x36ca5b0 has other callers and
already has a separate comparison.

## Joint compilation

[vote.patch](vote.patch) extends the MIT
[address-vote probe](../RE-010-node115-order-batch-and-validator-vote/README.md)
in a scratch copy. Compile both handlers in the same crate for each router
so both must use the same finish symbol and the same add contract. The key
path uses the [staking probe](../RE-008-node115-staking-identity-batch-12/README.md)
transparent 32-byte key layout. It reads the epoch at +0x3f60, calls
through 0x64e6478, and on tag 0x1a2 supplies a present key and absent
address. The recording state moves the epoch and vote fields by 0xb70.
Type names, unused fields and opaque call contracts are inferred.

[comparison.json](comparison.json) records source and target bodies,
unwind records and every operand. Two builds agree. Only four-byte
GOTPCREL and PLT32 fields with addend -4 are masked. All 18 operands have
checked destinations including the memcmp import. The CIE and CFI agree
after excluding FDE linkage, initial PC and trailing zero padding. No
LSDA. The unplaced direct and timed bodies coincide in each pair, yet
their PLT32 calls target different FDEs. Count each extent once.

* The three 903-byte address controls match all 891 bytes outside
  relocations apiece. These are already compared.
* The three 812-byte key probes each match 796 of 800 outside
  relocations. At offsets 109 and 117 the node stores xmm0 at rsp+0x183
  before xmm1 at rsp+0x193. Rust reverses those stores. The differences
  at 111, 113, 119 and 121 remain failures. The exact extent and CFI
  alone would have missed them.
* The verifier drops each mask individually and checks a one-bit
  mutation at every offset against the observed mismatch set, the two
  store encodings or the operand destination. It never places operands
  or changes the order of the compiled bytes.

## Proposed counts

Use the [parent member list](../RE-001-node115-l1-envelope/members.tsv)
keyed by start and replace or add the 15 rows in [delta.tsv](delta.tsv).
Eleven are new to this allocation from the snapshot, one incorporates
[the direct link](../RE-001-node115-l1-direct-link/README.md) and three
change from open to failed above. The script checks the twelve previously
compared rows carried solely by packet evidence. It replays graph edges
across 135,313 text FDEs and excludes 18 partial catalogue extents.
Shape grouping masks RIP-relative disp32 and branch rel32 only. The 3,499
shapes are a similarity measure. Only the 8,443 distinct extents count.

| Component | Proposed | Raw | Relocation only | Failed | Uncompared | Other owner lead | No lead |
|---|---:|---:|---:|---:|---:|---:|---:|
| action-wire | 3862 | 744 | 3107 | 0 | 11 | 106 | 1 |
| action-dispatch | 672 | 29 | 579 | 3 | 61 | 22 | 2 |
| exchange | 687 | 241 | 438 | 0 | 8 | 71 | 0 |
| orderbook | 1071 | 227 | 840 | 0 | 4 | 81 | 1 |
| risk | 881 | 365 | 505 | 6 | 5 | 46 | 2 |
| assets | 659 | 119 | 535 | 0 | 5 | 49 | 0 |
| fees | 362 | 76 | 283 | 3 | 0 | 23 | 0 |
| vaults | 249 | 125 | 123 | 0 | 1 | 13 | 0 |
| Total | 8443 | 1926 | 6410 | 12 | 95 | 411 | 6 |

Eight failures differ in extent. Four differ in bytes. The comparison
columns inherit snapshot classifications and do not independently clear
placed-code or shared-source concerns. Stopping at the five handoffs
leaves 3,850 other reachable FDEs versus 3,855 without that cut. The
difference is precisely the five bodies, since other paths still reach
their descendants. Counts are provisional. Indirect targets, candidate
table tails, outside-FDE edges, disputed allocations, helper bodies and
whole-program placement remain open. The vaults row measures an allocation. The typed review below proposes 200 vaults functions.

## Vaults ownership and the two buffered seeds

The [vaults ledger](../RE-001-i3925-vaults-owner-ledger/ledger.tsv) follows
source type ownership. [vaults.tsv](vaults.tsv) checks its extents against
the binary and reconciles the body, derive and decoder rows with the
allocation above. Count rows marked both or typed to recover
the 197 typed vaults functions, 67 raw, 107 relocation-only and 23 open at the
pinned catalogue. Of these, 165 overlap the allocation. The 32 additional
functions include 22 open bodies and 10 registered elsewhere. The 84
allocation-only records include 55 action types, 10 unplaced derives,
six drops, four generic functions and nine outside the ledger. Keep these
separate until the other owners are reviewed. These sets overlap and
must never be added. The ledger remains incomplete. A later registration
for 0x18c1e80 is outside this snapshot.

Three of the nine missing ledger rows have direct type evidence. Slots
0x64256e8, 0x6480b98 and 0x649ad30 point to the 25-byte formatters
0x292dd30, 0x44dc290 and 0x4d9c2d0. Each passes the 40-byte literal
`adjacently tagged enum VaultRelationship` at 0x7d0aac through the
format writer method at +24. The first two tables are referenced by
the map callers, the third by 0x4d62e90. Adding those three under the
ledger's derive rule gives the **200-function ownership proposal**,
67 raw, 110 relocation-only and 23 uncompared. Filter vaults.tsv on
`proposed=yes`. This review leaves the allocation table intact.

Two allocation gaps can be explained directly. [seed.rs](seed.rs) is an
independent probe of the buffered branch of the VaultRelationship reader.
The map visitor at 0x2863220 calls 0x2867660 and 0x2867730. Its twin
0x4443c50 calls 0x4447ba0 and 0x4447c70. The adjacent 199-byte functions
are reached only from their respective maps. Their tags 0 and 1 pass
VaultRelationship and Normal or Child to the unit reader. The remaining
arm tail-jumps to the parent helper. The other two stream seeds also have
a sequence caller each and distinct method slots 0x643bb50 and 0x6488cb8.
[seeds.json](seeds.json) records both chains including exact FDE ends.

Both buffered functions match all 171 non-relocation bytes and have 171
raw equal bytes each. Each has four PC32 literal loads, two PLT32 calls
and a PLT32 tail branch, all four bytes with addend -4. The CIE and
CFI checks use the same rules as the vote comparison. The two sets of
seven destinations differ at every position. Lowercasing Child in a third
build leaves the text comparison green but fails the literal at +49 in
both copies. Thus the two [family B](../RE-002-node115-serde-family-b/README.md)
allocations to bridge and vendored crates both have direct vault type
evidence. The probe has only one symbol and cannot establish both linked
placements. Content and error layouts are stand-ins, as are the bodies
of both downstream readers. No existing claims were changed. Next check
the remaining six allocation-only rows outside the ledger and compile
the 650-byte reader at 0x4d62e90.

## Replay

From the repository root on Linux x86-64 with Python 3.12, Capstone 5,
pyelftools 0.33, GNU patch, rustc 1.95.0 and cached locked dependencies.
The scripts use the prior L1 packets and the owner review LFS object
37cdb288399fb1639e04582777900bd48b0117839f037353795ad4e49df4a798
from the checkout or local LFS cache. The build uses ThinLTO, opt-level 3,
16 codegen units and overflow checks. The probe emits objects only.
[votes.log](votes.log) lists size, raw equal, equal outside relocations
and residual offsets. [inventory.log](inventory.log) records the counts.

```sh
p=research/work-items/RE-001-node115-l1-votes
bash "$p/build.sh"
python3 "$p/votes.py" >work/l1-votes/replay.log
cmp "$p/votes.log" work/l1-votes/replay.log
python3 "$p/closure.py" >work/l1-votes/inventory.log
cmp "$p/inventory.log" work/l1-votes/inventory.log
python3 "$p/vault.py" >work/l1-votes/vaults.log
cmp "$p/vaults.log" work/l1-votes/vaults.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_identity_readiness_115.py tests/test_component_denominators_115.py tests/test_action_dispatch_order_batch_and_validator_vote_115.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```
