# RE-010 #3925 · Vault debit and credit after sparse reserve

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Working revision d16e1aef7e952bf2ff163d6da6ade0fbf1a26937.

## Evidence

Change types: non-ui

Proof of change: src/node115-vault-weight-update/reserve.rs connects
Movement::apply_resizing to rehash_index and the subsequent insertion
probe. before.txt shows the prior apply_resizing unwrap stop and the
separate baseline apply_indexed_growing stopping 57 times. Both writer
directions now complete even when a sparse reserve and row move coincide.
Detached staging preserves rejection atomicity and copies back into
the original table. Temporary Rust scratch space is an adapter choice.

Runtime logs: results.txt and regression.txt. Sibling target.txt files
verified below contain ELF VA bytes and FDE bounds. See occupied-balance
for 0x4472f67 and 0x447dc07 calling 0x4717ed0, vacant-writer for
0x4717f4e reaching 0x3ec8320 and index-resize for the reserve relocation
through 0x64e6320 at 0x3ec8400. After the sparse growth store at
0x3edb9ba the writer reloads the index at 0x3ec8406 and probes again
at 0x3ec8420. The insertion path consumes growth and writes tags before
the balance store at 0x44730cd or 0x447dd6d.

Test results: debug and release each passed 32 tests and all 512
synthetic postimages. Of 57 reserves, 28 debits and 29 credits include
11 and 14 row moves respectively. The other 455 reuse deleted slots.
No index relocation. Compare membership result, 320 ledger bytes, 8512
row bytes, full index and 232-byte leaf. Exactly 4096 raw differences
at appended row padding [116,120) and [148,152), restored to input fill
173. Changing writer and sparse placement tag shifts affected 56 and
29 outputs. Regressions cover 152 allocating and 128 sparse reserves
and 192 prior writer cases per profile.

## Reproduce from root with FDE index

    p=research/work-items/RE-001-i3925-vaults-membership
    for item in occupied-balance vacant-writer index-resize; do
        bash "$p/$item/target.sh" | diff "$p/$item/target.txt" -
    done
    for item in sparse-writer sparse-reserve resizing-writer; do
        bash "$p/$item/check.sh"
    done

For before.txt overlay this packet on the working revision and run the
sparse-writer check through its first debug probe. Static only. The MIT
resizing-writer harness is adapted here with sparse fixtures and the
sibling signed comparison model. Cached old hashes isolate placement
and need not be reachable from real keys. Comparison, copy and row
allocation are hooks. No unwind, compiled identity, registry or gate
claim. Next test repeated writes with genuine cached address hashes
and lookup after displacement.
