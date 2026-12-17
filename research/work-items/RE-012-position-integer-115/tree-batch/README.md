# RE-012 #3921 position tree to response handoff

Info API, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9385220b13977eaab34dd3332ace13cfad1e284b. Previously the tree
cursor and two-span collector ran separately. MIT tree_batch.rs
joins position_cursor.rs to the shared lazy producer loop in
response_batch.rs. The original span entry point remains available.

## Reproduce

From root with Linux x86-64, versions and input digests in offline.log.
Only local synthetic drivers execute. No Cargo or dependency changes.

    p=research/work-items/RE-012-position-integer-115
    python3 "$p/tree-batch/check.py" | cmp - "$p/tree-batch/offline.log"
    python3 "$p/response-batch/check.py" >work/flat3921.log
    tail -14 work/flat3921.log | cmp - "$p/tree-batch/flat-replay.log"
    diff -U0 "$p/response-batch/offline.log" work/flat3921.log
    rustfmt --edition 2021 --check src/node115-position-integer/{tree_batch,response_batch}.rs "$p/tree-batch/driver.rs"

Expected diff only response_batch.rs digest d849fae0… to 6b356fee…
after replaying 1470 batches and nine controls. The old log is preserved.
The zero-word mutation gives an unused variable warning.

## Evidence

ELF VAs, readelf -wf, objdump -dw -Mintel and Capstone. Full caller
[0x2370ff0,0x23714de) decoded, focused output here. See response-batch
and tree-cursor siblings for full loop and iterator bytes. Before the
first retained producer output 0x2371073 advances R15's iterator.
Tag 2 at 0x2371096 repeats that loop. After success the stores through
0x2371236 copy 104 bytes including the 72-byte cursor to stack +80.
At 0x237123b the captured context is now at +152. At 0x23712c0 the
second loop passes stack +80 to the same iterator. Both loops load
the key through RAX, pass RDX's value pointer in RCX, call 0x2c7fd80
and check tag 2. This explains why a zero-size prefix advances the
original cursor but subsequent rows after first success do not.

## Comparison and limits

1792 batches at rustc edition 2021 opt 0 and 3 against independently
ordered keys in four three-leaf images, 5 through 11 entries per leaf
in steps of two. Every prefix plus one past end, direct and grouped.
Compared all nine original words, capacity, order, asset name byte,
tag, divisor, adjustment and quantity bits, range and positive candidate
bits (zero for absence). Includes 472 empty successes, eight capacity
64 results, 232 producer stops and 48 past-root stops. A failed divisor
or missing tier at a separator precedes a later invalid traversal.
Five cursor handoff mutations diverged. Tree images use the offsets
verified in tree-cursor. Candidate math uses grouped-flat's oracle.

Stable context and pre-resolved pure word lookups, normal diagnostics,
successful allocation and non-span input assumed. Stop is a projection
boundary. The original buffer models stores only, with no Rust reuse
guarantee. No captured execution, identity comparison, masks, registration
or gate. Next trace the caller constructing the 104-byte iterator and
binding its context to the selected view.
