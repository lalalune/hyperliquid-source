# RE-010 #3925 · Vault debit and credit across index relocation

Vaults, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 32a898bc64e70f44ff6409d310b6a27527c2c956.

## Evidence

Change types: non-ui

Proof of change: src/node115-vault-weight-update/reserve.rs connects
the allocating reserve to the detached ledger writer. before.txt shows
the original probe before adding the baseline arm. On identical inputs
the unchanged apply_indexed_growing stopped 165 times, precisely when
the target moved the index. Movement::apply_resizing returns and matches
all 192 postimages after the padding mask below.

Runtime logs: results.txt and regression.txt. The sibling target.txt
files replayed below contain bytes, ELF VAs and FDE ranges. In
occupied-balance the calls at 0x4472f67 and 0x447dc07 reach 0x4717ed0.
In vacant-writer, 0x4717f4e reaches 0x3ec8320. The low control bit
and growth test at 0x3ec83d5 distinguish deleted-slot reuse (0x80)
from empty insertion (0xff). index-resize verifies slot 0x64e6320
to 0x3edb5d0. On return 0x3ec8406 reloads controls and mask, then
0x3ec8420 reprobes. The 0x3ec85a0..0x3ec85ea block updates growth and
both tags before joining 0x3ec849a for length increment and row growth.
Final balance stores occur at 0x44730cd and 0x447dd6d.

Test results: debug and release each passed 31 crate tests, 152 reserve
regressions and 192 writer comparisons. 97 index-only moves, 68 both,
12 row-only, 15 neither. Compare membership result, 320 ledger bytes,
8512 row bytes, entire resulting index and 232-byte leaf. The only
1536 raw byte differences were padding at [116,120) and [148,152)
of each appended row, restored to input fill 173. Changing the new
tag shift affected 165 fixtures and the redistributed tag shift 133.
No other normalization. Raw and masked stream digests are in results.txt.

## Reproduce

From root with make fde-index output and default linker.

~~~bash
p=research/work-items/RE-001-i3925-vaults-membership
for item in occupied-balance vacant-writer index-resize; do
    bash "$p/$item/target.sh" | diff "$p/$item/target.txt" -
done
bash "$p/resizing-writer/check.sh"
bash "$p/index-resize/check.sh"
~~~

Static instruction analysis with synthetic hashes on old rows, comparison,
copy, fill, allocator and old allocation drop hooks. Rust stages the new
index to keep invalid storage rejection atomic, an adapter guarantee
only. No native failure, unwind, in-place rehash, compiled identity,
registration or gate claim. Next recover the sparse-table branch at
0x3edb642 including displaced row swaps.
