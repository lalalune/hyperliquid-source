# RE-010 #3925 · Vault ledger index allocation and redistribution

Vaults, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT, base a8b56be2788ac44d10efae9c9bed46b83695a96a.

## Evidence

Change types: non-ui

Proof of change: before.txt records the missing Rust API on base. Now
src/node115-vault-weight-update/{lib,reserve}.rs provides resize_index
for one additional entry after an empty-slot probe with no growth left.
This models the allocating branch alone. The caller must reprobe.

Runtime logs: target.txt records ELF VAs, FDE bounds, bytes and the
R_X86_64_RELATIVE at 0x64e6320. See ../vacant-writer/target.txt for
0x4717f4e calling 0x3ec8320. At 0x3ec83d5..0x3ec8406 the zero growth
and low control bit select reserve(index,1,rows,length,1). In
[0x3edb5d0,0x3edbd71), requested count <= half capacity goes to
0x3edb642 instead. For valid powers of two and one extra, max(capacity+1,
requested) implies 4 buckets from the sentinel and doubling otherwise.
The size check at 0x3edb6ca includes aligned reverse indices plus
bucket count + 16. The old control mask scan at 0x3edba7e takes the
lowest live bit first. At 0x3edbafe..0x3edbb9c cached row+120 hashes
drive triangular probing, short-table fallback and high-seven-bit
control copies. The old indices survive in reverse slot order. Pointer,
mask, spare capacity and count are committed at 0x3edbbf5..0x3edbc13.

Test results: results.txt includes tool versions and hashes. Per debug
and release build, 30 Rust tests passed and all 152 synthetic detached
postimages (134688 bytes) equal the static instruction evaluator with
no masks. Sizes 1 through 128 excluding 2, threshold and full counts,
shuffled indices, wrap and collisions. Each of two instruction mutations
changed 144 snapshots. The coverage assertion applies to the original
only since changing the cached hash offset can eliminate probe paths.
Fixtures isolate reserve and need not be reachable lookup layouts.

## Reproduce

From root with make fde-index output. Run bash "$q/build.sh" debug on
base with this packet overlaid for the expected unresolved import.

~~~bash
q=research/work-items/RE-001-i3925-vaults-membership/index-resize
bash "$q/target.sh" | diff "$q/target.txt" -
bash "$q/check.sh"
~~~

Static analysis only. Synthetic zero-backed allocation, fill and old
allocation drop are hooked. Invalid storage rejection is an adapter
contract. No native allocator failure, cleanup, in-place rehash, compiled
identity, registration or gate claim. Next connect the returning call
to the writer's reprobe and append.
