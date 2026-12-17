# RE-011 #3922 Integer errors within forwarded byte arrays

Component evm-rpc, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 78d734c313aea5277c416767d6f15873aa88d461. Independent MIT changes
in src/evm-rpc/src/handlers.rs and tests/forward_params.rs. Lock unchanged.

## Target path

offline.log contains linked ELF VAs, unwind extents, body hashes, selected
instruction bytes, slots and templates. Reuses the invalid-hex-value caller
and response trace. 0x1702da3 enters the array adapter. Its call at
0x16ef1a6 reads one item. Sign branches at 0x17057f4 set edx before
0x1700040. Cursor stores at 0x1700063 and 0x17000e3 consume digits.
The last digit bound at 0x170011c admits 18446744073709551615.
0x16ffd55 selects unsigned tag 1 or negates the magnitude, selecting
signed tag 2 only when the sign bit remains set. This includes i64::MIN
and excludes -0. See forward-arguments for decimal and exponent diversions.

Both tags compare unsigned against 256. On failure 0x17058f2 calls
0x5c54c30. Slot 0x640be18 resolves to 0x16f1010 writing u8. Tag table
0x945134 selects a shared integer format at 0x44c06b with distinct
Display slots for u64 and i64 (existing RE-002-node115-sysroot-shared-bindings-link
comparisons at 0x1689420 and 0x1689590).

0x170586b positions the error immediately, before 0x170583f sets error
tag 1. 0x16ef1d2 returns a null first word and the error pointer.
Following cleanup at 0x1702ddf the branch at 0x1702e05 preserves that
pointer via 0x1702ec9. At 0x173ed6c an existing nonzero line bypasses
position repair. Infer a column through the final digit even before more
items or a duplicate key. Rust retains the argument start and walks only
past preceding valid byte integers on failure, without indexing other JSON.

## Replay and results

Run from repository root on Linux x86-64. Build flags, versions and hashes
in offline.log. For before.json run with --before on the base with this
packet present and retain the final row. Only rebuilt Rust executes.

    r=research/work-items/RE-011-evm-raw-forward-115/invalid-byte-integer
    python3 -B $r/check.py >/tmp/byte-int.log
    cmp /tmp/byte-int.log $r/offline.log

1,728 single requests and two batches, 1,730 mismatches before and zero
after. Corrupting the position template changes every result. Counting
the outer bracket shifts 324 singles. regressions.log contains commands,
selected output and current source hashes. No binary execution, compiled
comparison, masks, full helper closure or gate request. Number overflow,
floats, malformed JSON and other item types remain outside the projection.
Next resolve nonnumeric items through 0x17006b0 and its expected-type slot.
