# RE-007 outcome fee preview (0x3c00900)

Risk 3916 lane, Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses in hex.

| Function | Bytes | Equal outside relocation fields | Relocations |
| --- | ---: | ---: | --- |
| 3c00900..3c00bce | 718 | 666/666 | calls IndexMap hash 47172c0 (2), get_index_of 3ed2280 (2), spot fee breakdown 3c16680; GOT memcpy, sdallocx (2), panic_bounds_check (2); indexmap Location (2); PLT _Unwind_Resume |

[verify.py](verify.py) builds [src/main.rs](src/main.rs) twice with Rust 1.95.0
(ThinLTO, 16 codegen units, prefixed jemalloc, indexmap 2.10.0), checks that
both builds are identical, compares the function with the target outside its
13 relocation fields and checks each relocation destination in the target,
including the file, line and column of the two bounds-check Locations. Ten
corrupted inputs are rejected. The raw log is [offline.log](offline.log).

The build remaps the vendored indexmap directory to
`/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap`, the path #115 records in the
Location at 6493b30. Without the remap only the path string differs (line 762,
column 26 are equal); the code bytes do not depend on it.

## Observations

* Two direct callers: 3c022ca (in 3c02190) and 3c02a6e (in 3c027e0).
* Arguments: out, state, mode byte, user address (20 bytes, by pointer),
  outcome id, one word copied to the result at 0x88, notional and the fee
  tracker (both on the stack).
* The outcome map at state+0x90 is the map 3c025e0 reads (160-byte buckets,
  value at 0, key at 0x98). The entry holds an f64 at 0x70 and at 0x78 a
  21-byte `Result<Destination, u8>` (tag 2 = Err with the code at 0x79).
* The outcome is looked up twice, before and after the fee call, each time
  through a helper that takes the id by value (each lookup has its own key
  slot); a missing outcome returns code 4. The second lookup frees the
  breakdown's builder share vector on error (tail call to sdallocx).
* The 0x48-byte request passed to 3c16680 is built as a temporary in the call
  expression (a named `let` keeps its lifetime to the end and blocks the
  sdallocx tail call). It nests a 0x20-byte pricing struct (multiplier
  `Some(entry+0x70)`, scale state+0x170, settle false, pricing 2) at offset 0;
  the store order in #115 matches the declaration order user, notional,
  cross, builder, mode, pricing.

## Limits

* Names are inferred. Field names of the request and breakdown follow the
  behaviour model in src/node115-fees/src/spot_fee_breakdown.rs, which calls
  the map entry a fee group; this packet calls it an outcome because the same
  map holds the outcome tokens read by 3c025e0.
* The entry's leading `String` only provides a niche so that rustc puts the
  value first in the bucket; its real type is unknown. Its other words are
  padding.
* `spot_fee_breakdown` is a stand-in with the real signature; only its
  address (3c16680) is compared here.

## Attribution

Registered as risk with its outcome neighbours 3c00bd0, 3c02d40
(RE-007-i3916-outcome-split-amount, RE-007-i3916-outcome-leg-plan). Both
callers (3c02190, 3c027e0) are risk functions not yet compared.

## Reproduce

    python3 research/work-items/RE-007-i3916-outcome-fee-preview/verify.py
    python3 tools/run_tests.py --only tests/test_outcome_fee_preview_115.py
