# RE-004 #3913 · FeeTrial visitor errors and Expected tables

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference a1294469bb. Static evidence. All 26 dependency windows already have entries in the
registry. This adds full operand placements and unwind checks only.
No new registration or change to the identity gate.

## Evidence

The [FeeTrial reader](../RE-004-fees-trial-reader/) connected two
numeric dispatchers with twenty methods and left 100 object references
unplaced. The [prior visitor study](../RE-002-node115-serde-fee-position-visitors/)
checked the roles and retained its original zero fields. Here the
compiler fields are evaluated at the ELF VAs and every resulting byte
is compared. The [log](offline.log) records inclusive starts,
exclusive ends, FDE addresses, callers and raw scores per method.

The direct E8 search finds 0x342c8a0 as the only caller for the twelve
record errors. At 0x342c8f2 it calls 0x3babaf0 for f32. Its i8 and
u8 methods each have two calls. The 14 calls cover twelve different
object bodies. An additional nine calls from 0x345e880 reach eight
field errors, kept as controls and excluded from registration.

The same build has six further error methods directly called from
0x19f23f0. Calls at 0x19f3005 and 0x19f334f both select visit_bytes.
The reader calls visit_newtype_struct at 0x19f31ba and visit_str
at 0x19f35d4. The remaining three direct visitors are controls for
field keys passed as a newtype, map or sequence. Each of these six
methods has only that reader as its detected direct caller.

The five placements per function are as follows.

* PC32 selects 0x6475158 for record errors. Its +24 RELATIVE slot
  leads to 0x3c4d2b0 and the text “struct FeeTrial” at 0x7b9abe.
  The field controls use 0x6474d18, 0x3c4cf30 and “field identifier”
  at 0x454c20. The direct visitors
  use the same literals through separate tables. Record errors use
  0x643be58 and 0x292dc50, field errors use 0x643d8d8 and 0x292ca50.
  All four 25-byte methods agree with the independent
  build after placing the literal. The verifier crosses the vtables
  as a negative control.
* GOTPCREL at the Unexpected formatter resolves through 0x64dfed0
  to 0x5c4f380. The method body is outside this comparison.
* PC32 selects the 16-byte Expected display at 0x452a050 for the
  numeric readers or 0x2d49fb0 for the direct visitors, both equal raw.
* PC32 selects the 30-byte invalid-type format at 0x44f07a.
* PLT32 selects the 154-byte custom error function at 0x3046740
  or 0x18be120 respectively. In both copies the format_inner, malloc, memcpy and handle_error GOT references
  reproduce all bytes. The memcpy import remains dynamic.

## Implementation and comparison

The [MIT model](../RE-004-fees-trial-reader/model.rs) instantiates
serde 1.0.229 and rmp-serde 1.3.0 in the existing locked harness.
The original crate graph and flags remain unknown. Two independent
builds agree. The [object bodies](bodies.bin) retain the original
fields. [The comparison](census.json) preserves the target bytes,
compiler symbols, displacements, CIEs and FDEs, formatters and controls.
The code check requires all 130 four-byte fields with addend -4.
Each is placed using S + A - P. The 12 methods agree on 1197 of 1425
raw bytes and all 1425 after placement. The eight controls agree on
740 of 892 raw and all 892 placed bytes. All 26 CFI checks pass.
The replay rejects 18,536 individual bit flips, 20 crossed tables and
80 other shifted references. No extra credit for controls or helpers.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, Capstone 5, GNU nm, repository
root. The [build script](../RE-004-fees-trial-reader/build.sh) uses
-O, overflow checks, 16 CGUs and ThinLTO. Only the independent Rust
tests execute.

```sh
set -eo pipefail
t=research/work-items/RE-004-fees-trial-reader
p=research/work-items/RE-004-fees-trial-visits
bash "$t/build.sh" | diff -u "$t/build.log" -
python3 "$t/census.py" | diff -u "$t/offline.log" -
python3 "$t/numbers.py" | diff -u "$t/numbers.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate with `python3 "$p/census.py" --write`.

## Remaining gaps

Indirect and tail callers, runtime formatting destinations, other
reader helpers, ELF placement and the full fees denominator remain
open. The [JSON and Serde format comparison](../RE-002-node115-json-serde-format-link/)
covers 0x5c4f380 separately. The remaining helpers of
0x19f23f0 with unplaced references include the Date and FeeRateMapSerde
readers at 0x17e3120 and 0x17c4630.
