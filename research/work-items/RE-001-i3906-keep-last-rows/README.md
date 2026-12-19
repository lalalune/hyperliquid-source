# RE-001 / #3906 — Keep-last compaction across three row widths

Linux x86-64 node #115, foundation / rust-alloc, eff444ae72. SHA-256
in records.json. Addresses below are ELF virtual addresses. Starting
from the unregistered 80-byte-row observation in RE-008-node115-state-row-order,
test whether the same generic operation accounts for two other vector
loops and their callers. The 48-byte case sits under the registered
foundation L1Map builder at 0x4d55cc0.

| Row | Caller instruction | Callee | Raw match | Keep-first maximum |
| --- | --- | --- | --- | --- |
| 22 | 0x3c6d500 | 0x3d9b280 | 357/357 | 227 |
| 48 | 0x4d55d28 | 0x5b2c860 | 326/326 | 238 |
| 80 | 0x4d545b1 | 0x5b2cb80 | 436/436 | 256 |

The key comparison loads 16 and four bytes. The equal arm swaps whole
rows before deduplication discards the earlier value. This retains the
last row of each adjacent run. The callers pass a stack vector at +64,
+8 and +8 respectively, reload its three words and compare the resulting
length with 64. Sorting stability and the business meaning of the payload
are outside this claim. The short layout also matches with one u16 in
place of two bytes, so the element type is ambiguous.

The Rust probe changes only the payload array between positive builds.
Removing the swap makes every emitted compact or dedup_by body shorter
than its target. All positive sections match complete FDEs with zero
relocations. Each one-bit mutation at all 1,119 positions fails raw
comparison. The next boundary to check is the unregistered 22-byte
builder at 0x3c6d480.

From the repository root with Python 3.11+, Capstone 5, indexed node115
and Rust 1.95.0 with x86_64-unknown-linux-gnu run

    python3 research/work-items/RE-001-i3906-keep-last-rows/verify.py
    PYTHONPATH=tests python3 -m unittest test_keep_last_rows_115

The verifier reads saved ThinLTO objects using the ELF helper in
RE-001-node115-upper-l1map-drop-variants. Neither executable runs.
