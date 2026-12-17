# RE-011 #3922 Nonnumeric items in forwarded byte arrays

Component evm-rpc. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c6307a203496e85e0a7375c43e0ee44ba73c2592. Independent Rust changes in
src/evm-rpc/src/handlers.rs and tests/forward_params.rs. Cargo.lock unchanged.

## Static observations and inference

See offline.log for ELF VAs, FDE extents and hashes, selected bytes, tables
and relocations. The invalid-byte-integer packet traces the array caller.
0x170581b diverts non-digits through 0x1705860 with the u8 visitor.
Table 0x47dfc4 dispatches from '['. Sequence and map arms at 0x1700936
and 0x170092d set tags 10 and 11 without changing the cursor. Boolean
arms consume the literal and store tag 0 with the payload in byte one.
Null tag 7 bypasses the generic formatter at 0x5c5511f. The quote arm
uses the same string decoder as invalid-hex-value, then sets tag 5.
0x17008ca resolves to invalid type formatter 0x5c54bd0. Position repair
at 0x17009a1 precedes the second repair at 0x170586b, which keeps a
nonzero line. Thus the response should count only leading whitespace
for containers and all raw token bytes for scalars. The implementation
reuses the scalar parser at the first rejected item in the original slice.

## Offline comparison

From repository root on Linux x86-64 with cached locked dependencies run

    r=research/work-items/RE-011-evm-raw-forward-115/invalid-byte-type
    python3 -B $r/check.py >/tmp/type.log
    cmp /tmp/type.log $r/offline.log

Use --before on the base with this packet available and retain the last
row as before.json. Build flags and versions in offline.log. Only rebuilt
Rust executes. regressions.log records source hashes and additional checks.
1,536 single requests and two batches changed from all mismatches to zero.
Includes escaped text, multibyte keys, duplicate fields, preceding valid
bytes and later range failures. Template corruption changes every response.
No compiled match, normalization, helper closure or gate requested.
Malformed JSON, floating point and exhaustive Unicode formatting remain
open. Next trace the expected type of the argument itself at 0x17031d5.
