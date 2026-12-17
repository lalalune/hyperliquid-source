# RE-012 #3921 One account image through summaries and positions

Info API Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 77c1b16239590e81e2eb82f81ff1e1f0a91e605e. Independent MIT
src/node115-position-integer/snapshot_response.rs joins summary_fold,
position_input, position_cursor and account_response. The earlier logical
iterator and twelve summary input words are now derived from one image.

## Reproduce from project root

    d=research/work-items/RE-012-position-integer-115/snapshot-response
    python3 "$d/check.py" | cmp - "$d/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/snapshot_response.rs "$d/driver.rs"

Linux x86-64 tools, source and fixture hashes in offline.log. Uses
grouped-flat/check.py for records, synthetic candidate expectations and
temporary rustc 2021 rlibs. No Cargo changes. Only synthetic Rust executes.

## Evidence

ELF VAs, text file offsets subtract 4096. Raw FDE disassembly and RELATIVE
records in offline.log. The direct call at 0x3bebb05 uses 0x37c5ba0 while
0x2371073 uses 0x238ddb0. Both 548-byte cursor FDEs share 532 bytes
verbatim. All 16 differences are four disp32 operands beginning at decimal
521,527,536,542. Both calls use slot 0x64df830, while the two diagnostic
data addresses differ per body. No blanket mask. The complete target
comparison justifies reusing the forward cursor on normal inputs. It is
not a compiler match or placement. The value copy consumes 64 bytes in
the fold, with last accessed field ending at +60 in these modes.

The fold reads the same four-word header and account +72 signed seed.
At 0x2b91ff5 R15+0x148 supplies R9 for all passes. Base and length at
+8/+16 match direct R14+0x150/+0x158 in the producer via the R15 spill
at 0x2b92255. Grouped marks can differ. The later signed lookup through
0x64e5078 runs once after the three summaries and before position work.

## Results and limits

Python builds sorted logical rows before ring rotation or distribution over
a root and leaves. 1080/1080 per opt 0 and 3, 780 normal results and 300
stops. Checks ten binary64 words, time, capacity, ordered asset initials,
tags, divisors, adjustments, sizes, magnitudes, tier bytes, candidates
and signed lookup count. Empty sizes still fault for zero divisors or
missing mode-two tiers. Tagged missing tiers can reach the producer.
Both tier layouts, distinct grouped prices and saturation near signed
extremes included. All eight mutations diverge, including 560 differences
when using grouped marks in the summary. The skipped callback mutation
produces an expected unused-argument compiler warning.

Assumes resolved valid stable snapshots, representable addresses,
returning diagnostics and successful allocations. Cursor failures collapse
to host Image. No native ABI, cleanup, byte registration or gate claim.
Next connect the separate account lookup at 0x446bdd0 and mode four,
retaining its distinct lookup even when the caller supplied an account.
