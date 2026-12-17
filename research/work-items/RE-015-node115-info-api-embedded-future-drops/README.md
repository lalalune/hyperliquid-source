RE-015 / 3921: two future destructors rebuilt from existing info-api harnesses
================================================================================

- Component: info-api
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: two complete FDEs match outside their relocation fields. Both are newly registered.
  No progress gate is requested. This packet adds no harness: verify.py builds the committed
  harnesses of two other packets in place and pins their source digests.

| FDE | Harness | Rebuilt symbol | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| 0x29ea1e0..0x29ea321 | RE-015-node115-info-api-identity-batch-5 | drop_in_place of the mylib::Outer::combined future | 321 | 293 | 32 | 0 |
| 0x29f1dc0..0x29f1e6a | RE-015-node115-stream-f-logic-wave2-byte-matches | drop_in_place of the mylib::AbciStateInfoHandler::wa_str24_r128e2 future | 170 | 154 | 16 | 0 |

Numbers come from verify.py; offline.log holds the recorded run.

## Observed

- 0x29f1dc0 is the destructor in five node vtables (0x64430b0, 0x6443310, 0x6443350, 0x6443490,
  0x64434b0; size 96, align 8). Their poll slots are 0x2982cc0, 0x29819f0, 0x297f8c0, 0x2981e20
  and 0x29800f0, which the wave-2 packet matched as the wa_str24_r112t419 (four) and
  wa_str24_r128e2 (one) async_trait futures. The harness emits one drop body for both.
- 0x29ea1e0 is called directly from 0x2975d77, 0x297752e and 0x29ebcea (futures that embed the
  combined future), and itself calls the reply-body destructor 0x29f2e20 twice.
- Every relocation is checked by symbol: the rebuilt symbol of each field must be the one whose
  node address it reaches (_rjem_sdallocx -> 0x64df4a0, _Unwind_Resume -> 0x63f0a50,
  drop_in_place of myinner::Body -> 0x29f2e20).

## Inferred or unresolved

- A destructor depends only on the future layout and on which fields own memory. The polls of
  these futures are not claimed here; 0x29698d0 (batch 5) and the wave-2 polls already are.
- That 0x29ea1e0 is the destructor of the future whose poll is 0x29698d0 is inferred from the
  layout match and the call to 0x29f2e20; no vtable names it.
- Names are the harness names and are inferred.
- Found by comparing every unregistered FDE in 0x2900000..0x2b00000 of at least 40 bytes with
  the drop_in_place symbols of four harness builds (scratch search aid, not evidence).

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates of both harnesses
(cargo +1.95.0 fetch --locked in each). No captured code is executed.

    (cd research/work-items/RE-015-node115-info-api-embedded-future-drops && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-015-node115-info-api-embedded-future-drops/verify.py --rebuild --self-test
    python3 -m unittest tests.test_info_api_embedded_future_drops_115 -v
