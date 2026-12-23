# RE-010 #3925 · Growth of the packed vault ledger row vector

Vaults, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d27c9e36e126a6c2df03dd310465319566e65de5. MIT.

## Evidence

Change types: non-ui

Proof of change: before.txt records E0599. Previously a full vector stopped
the detached writer. Movement::apply_indexed_growing in
src/node115-vault-weight-update/membership.rs now models the allocation
requests and relocation using supplied outcomes and preserved row backing.

Runtime logs: results.txt, regression.txt and target.txt. Sibling
vacant-writer/target.txt shows ELF VA 0x3ec84ad branching to 0x3ec85fc.
The preferred capacity is min(2 * length, 0xd79435e50d7943). The caller
skips the preferred request if it gains at most one element. Failure at
0x3ec8649 also takes the length + 1 path. Calls at 0x3ec8644 and 0x3ec8716
enter FDE [0x43bd550,0x43bd639) with alignment 8 and stride 152.
The interpreted helper multiplies and checks sizes and selects slot
0x64df480 for initial allocation or 0x64df588 for resize. Successful
results update base and capacity before append and balance writeback.

Test results: 29 Rust tests, 192 new comparisons and 1536 regression
comparisons per profile. Lengths 0,1,2,3,8,17,28 x 16 keys, with 80
additional first-request failures for lengths >=2. Both directions and
duplicate/new membership. Compare both request sizes, membership result,
ledger (including relocated address), detached rows, index and leaf.
Raw target hash and difference count precede normalization in the
comparison workflow. Exactly 1536 padding differences across 192 appends,
masked only at [116,120) and [148,152) in each new row. Changing the
preferred threshold alters 16/112 no-failure snapshots. Changing fallback
capacity alters 112/192. Synthetic allocations preserve the old prefix.

## Reproduce

From root with make fde-index output, default linker. Baseline needs
the base Git object and should fail.

~~~bash
d=research/work-items/RE-001-i3925-vaults-membership
q=$d/row-growth
bash "$q/baseline.sh"
bash "$q/target.sh" | diff "$q/target.txt" -
bash "$d/vacant-writer/target.sh" | diff "$d/vacant-writer/target.txt" -
bash "$q/check.sh"
bash "$d/vacant-writer/check.sh"
~~~

Static only. Allocator slots, comparison and copies are hooked. Synthetic
controls isolate paths. No real allocator, terminal allocation failure,
unwinding, large capacity fixture, compiled match, registration or gate
claimed. Next trace index growth through the indirect call at 0x3ec8400.
