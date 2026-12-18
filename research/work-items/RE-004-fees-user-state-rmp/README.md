# RE-004 #3913 · Which reader reaches the UserFeeState visitors?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 90570199e7. ELF VAs, exclusive ends. One new rmp-serde
dependency interval. No helper or gate credit.

## Caller and field evidence

The E8 callers of 0x1a75ac0..0x1a776df are 0x19bdf20 at 0x19bf266
and 0x22a8850 at 0x22a88f7. These are the enclosing record and
optional wrapper on the [fee user pair path](../RE-004-fees-user-pair/).
The result here is the 120-byte fee state within that record.
The [sequence visitor](../RE-004-node115-fee-state-visitors/) at
0x1810b60 handles the byte-sequence case. This comparison places
the enclosing any_inner specialization, including the map path.

The four single-byte names referenced on duplicate-key exits are
s at 0x5c87d4, t at 0x5c8d24, r at 0x5c8baf and b at 0x5c8990.
The shared format at 0x43351a and custom error at 0x18be120 are
checked independently. Rate reads reach 0x27667a0. Other calls
reach 0x27629f0 for Boms, 0x22a3100 for optional FeeTrial and
0x19ccaf0 for ignored values. Numeric dispatch uses 0x64e3a30,
0x64e3a38 and 0x64e2228, resolving to 0x346b310, 0x33ca340 and
0x3423120. Names are inferred. The economic meaning of Boms and
the semantic names of the rate positions remain unknown.

## Comparison and exclusions

FDE 0x109c334 agrees with the full 7199-byte optimized STT_FUNC.
6906 bytes agree raw. All 7199 agree after S + A - P at 35 PC32,
24 PLT32 and 18 GOTPCREL fields. The 2120-byte dispatch area at
0x53c394 uses bases +0, +900, +972, +1872, +1948, +2024 and +2100.
All 530 entries resolve to 57 distinct instruction starts. Four
panic locations retain the line and column and decode.rs suffix
with different path prefixes. CFI, personality and the 80 LSDA bytes
at 0x1b4884 agree. [census.json](census.json) contains both raw sides
and all placements. The 17 helpers also agree in full after placing 106 fields in
6131 bytes. The replay checks 367 more dispatch entries, including the
recursive IgnoredAny table. The field Expected table at 0x643ce38
reaches 0x292ca50 and "field identifier" at 0x454c20. The value table
at 0x643cb38 reaches 0x292cd90 and "struct UserFeeState" at 0x7b9b87.
Both 25-byte formatters match after placing their object PC32 field.
The verifier rejects swapping the two formatter pointers, as well as
moving each of the 106 helper bindings.

Two same-shape FDEs at 0x30673b0 and 0x4a06570 have different
FeeRateMap callees (0x36a5440 and 0x5497a80). Neither is counted.
The controls reject 57592 single-bit flips, 77 shifted bindings,
two shifted extents and 35 data, pointer or LSDA changes. The
enclosing reader differs in this build. A [four-unit comparison](../RE-004-fees-user-record/)
places 0x19bdf20 using the same input. No runtime
equivalence or full fees coverage claim.

## Reproduce

Use the [pair build](../RE-004-fees-user-pair/build.sh) unchanged,
Rust 1.95.0 with ThinLTO, Python 3.12 and Capstone 5. Four independent
Rust tests include defaulted fields, a positional four-rate array,
all four duplicate keys, short rates and a trial missing its expiry.
No target execution. From repository root run

```sh
set -eo pipefail
q=research/work-items/RE-004-fees-user-pair
p=research/work-items/RE-004-fees-user-state-rmp
bash "$q/build.sh" | diff -u "$q/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate with `python3 "$p/census.py" --write`. See the [raw log](offline.log).
Further descendants of the numeric visitors, indirect call resolution
and runtime allocator behavior remain open.
