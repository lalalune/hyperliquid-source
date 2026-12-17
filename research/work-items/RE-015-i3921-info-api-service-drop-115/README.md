# RE-015 / #3921 / Info API service future cancellation

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Agent `bx_f8vypmgd_agent-4`, Slice B. All addresses are ELF virtual addresses.
Does the Rust source for the service poll also reproduce the destructor called when a request is abandoned?

## Result

At base `1ea8993f74`, the dispatcher map identified the drop path without byte credit.
The batch 11 Rust harness from `e3e3cf9f6e` now supplies the full rustc section for
`0x29ebca0..0x29ebd83`. This adds one relocation-qualified FDE to the Info API shard.
Of 227 bytes, 185 agree raw and all 183 outside relocations agree. No raw-equal FDE.
The packet contains unlinked compiler output. No placement or address substitution is used.

## Observations

- Node vtable `0x6441e80` pairs this destructor with poll `0x29738e0`.
  The linked Rust vtable pairs the corresponding two symbols with the same size 496 and alignment 8.
- The byte at +0xb3 selects one of 56 entries at `0x600a70`. Every relative target in
  the object table resolves into the destructor section and agrees with the node.
  State 0 drops the request. States 1 and 2 return. States 16, 25/26, 32 and 49
  drop embedded futures at +0xd0. Other suspended states drop the boxed query at +0xd0/+0xd8.
- State 3 clears +0xc9 and the word at +0xc5. State 15 clears +0xc8.
  The two landing pads at offsets 188 and 212 repeat these stores before unwinding.
  The four call-site rows agree, including both exceptional destinations.
- Only eleven 4-byte displacements are excluded, one PC32 table reference and ten PLT32 edges.
  The latter independently agree with the poll's symbol bindings for the boxed query, auction,
  combined query, vault summaries, request, user role and unwind resume. There are eight distinct
  destinations including the table. No other literal or data reference is masked.

## Limits

The state names and interpretation of the stores as drop flags are inferred from the poll.
This checks cancellation dispatch, not every helper implementation, the full exception metadata,
or runtime behavior. The full component denominator and identity gate remain open.
The separate settled-question reply cleanup needs its own map-layout check.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, rustc 1.95.0, GNU nm. Run the commands below from the repository root.
  The verifier builds the locked batch 11 workspace offline with thin LTO, 16 codegen units,
  opt-level 3 and overflow checks. It rejects nine counterexamples.
- Proof of change: [records.json](records.json) preserves the raw differences, relocation fields,
  source hashes, symbol bindings, state destinations, layout and landing pads for the new FDE.
- Runtime logs: [offline.log](offline.log) records the static rebuild and controls. No captured code ran.

~~~sh
python3 research/work-items/RE-015-i3921-info-api-service-drop-115/verify.py --rebuild --self-test
python3 -m pytest -q tests/test_info_api_service_drop_115.py
(cd research/work-items/RE-015-i3921-info-api-service-drop-115 && sha256sum -c MANIFEST.sha256)
~~~
