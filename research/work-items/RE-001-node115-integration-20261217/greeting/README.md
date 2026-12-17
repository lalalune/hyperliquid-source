# RE-012 · Issue #3911 · TCP greeting decoder at 0x2ce1590

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

Change types: non-ui

Proof of change: The [greeting decoder](../../RE-012-node115-transport-greeting-decode/README.md)
in `c569c9eb8` has the right length and six confirmed relocation
fields. It still differs at 34 other byte positions. The first difference
at +102 concerns the register holding the result tag of the first scalar
read. The Rust compiler uses DL and #115 uses CL. The return at +368
writes the tag and the next byte first in the rebuilt object and last
in #115. The target writes the word at +2 first. Both variants converge
at +394. These register and store differences stay unmasked.

[Static comparison](observations.log) checks both complete body hashes,
the six destinations, all 34 mismatches, and 414 single-bit controls.
[Offline logs](offline.log) retain the Linux replay, the two original
census failures and the focused regression run. The old tests required
every same-length window to pass. That contradicted the original decoder
test and blocked validation of the four independent map bodies in
#11164. The census now requires the exact failed compiler body, target
digest and difference positions while this row is unequal. Every other
row must qualify. The catalogue must count the unequal row only as a
comparison. No masks, byte counts, original results or gates changed.

## Reproduce

Run the original packet's locked Linux build for the object replay.
From the root of the integrated revision run the following commands.

```sh
p=research/work-items/RE-001-node115-integration-20261217/greeting
python3 -B "$p/verify.py" | diff - "$p/observations.log"
python3 -B -m pytest -q --tb=short tests/test_transport_greeting_decode_115.py \
  tests/test_transport_peer_placement_115.py tests/test_transport_visitor_placement_115.py \
  tests/test_first_party_byte_census_115.py tests/test_node115_catalogue.py \
  tests/test_audit_i8595_source_license_bom_115.py
```

The full decoder, the 243-byte scalar helper and transport identity remain open.
