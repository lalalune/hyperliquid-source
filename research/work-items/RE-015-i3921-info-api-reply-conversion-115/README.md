# RE-015 / #3921 / HTTP conversion after the request future completes

Agent `bx_f8vypmgd_agent-4`, Slice B. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All locations are ELF virtual addresses. Which replies use the caller's
status, and which cleanup runs if building the response unwinds?

## Observations

The matched batch 10 handler calls `0x2b92590` at `0x2e40b10`.
Its rebuilt object has a PLT32 relocation to `mylib::respond` at +7681.
The separate [Rust model](reply.rs) matches the complete previously
unregistered FDE `0x2b92590..0x2b92721`. Of 401 bytes, 369 agree raw
and all 365 outside the nine four-byte relocation fields agree.
No raw-equal FDE. No literal, jump table or placed operand in the section.
The caller receives no new credit.

| First word | Observed path | Status |
| --- | --- | --- |
| 3 | Copy 136 bytes from +8 and invoke the converter through slot `0x64e77e0` | Converter reads +128 of the copy |
| 4 | Pass zero to `0x2e4a270`, which references the four bytes `null` | Store the input status at response +104 |
| Other valid tags | Pass the 72 bytes at +96 to `0x2e49700`, then pass the first 96 bytes to `0x2a6c4c0` | Store the input status before extending headers |

The raw slot resolves to `0x2ed92e0`, which references `content-type`
and `application/json`. Both other converters reference `null` and
`application/json`. The header extension references `size overflows MAX_SIZE`.
The verifier checks those downstream references separately. The five
call-site table rows agree. A panic constructing JSON drops headers
at pad +376. A panic extending headers drops the response at pad +363.
Both paths resume unwinding, with a second panic routed to +395.

## Inference and limits

An optional two-variant body produces this dispatch. An early flat
three-variant model with a separate header helper gave 328 bytes.
This establishes a compatible layout only. The batch 10 caller model
uses a flat enum and a stand-in response builder. The new comparison
does not link the two models together. The raw converter is declared
as an external Rust interface. Its test sink only checks forwarding.
The JSON helpers use the batch 10 HTTP model. Their full code, allocation
behavior, private error types and the integrated response remain open.
The header extension is a dependency specialization. No helper identity,
component denominator or gate change is claimed.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, GNU readelf 2.42, rustc 1.95.0. Batch 10
  from `c4d7375a18` supplies the locked offline Cargo build and caller.
  The new library uses edition 2024, PIE, opt-level 3, overflow checks
  and 16 codegen units. A single unit yielded 3,186 bytes.
- Proof of change: [records.json](records.json) preserves hashes, raw
  differences, all nine symbol bindings, witness addresses, unwind rows
  and controls. [bodies.bin](bodies.bin) is the unlinked rustc section.
  The wrong converter variant yields identical instructions and relocation
  offsets but substitutes `text_response` at +83. The mapping check rejects it.
- Runtime logs: [offline.log](offline.log) records the rebuild, six rejected
  controls, three Rust model tests and two packet tests. No captured
  program ran.

~~~sh
d=research/work-items/RE-015-i3921-info-api-reply-conversion-115
python3 -u "$d/verify.py" --rebuild --self-test
python3 -m pytest -q tests/test_info_api_reply_conversion_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~
