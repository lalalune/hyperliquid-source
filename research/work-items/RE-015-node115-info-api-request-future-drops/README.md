RE-015 / 3921: destructors of the boxed name-request futures
=============================================================

- Component: info-api
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: two complete FDEs match outside their relocation fields. Both are newly registered.
  No progress gate is requested.

| FDE | Rebuilt symbol | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x29e1040..0x29e10ea | drop_in_place of the myinner::Handler::by_name_a future | 170 | 154 | 16 | 0 |
| 0x29e2d90..0x29e2e3a | drop_in_place of the myinner::Handler::by_name_paged future | 170 | 154 | 16 | 0 |

Numbers come from verify.py; offline.log holds the recorded run.

## Observed

- The four name-checked wrappers matched in RE-015-node115-info-api-identity-batch-4
  (0x2968470, 0x2968810, 0x2968b40, 0x2968e70) box an inner future. The vtables of those inner
  futures (0x6442e50, 0x6442e30, 0x6443450) name 0x29e1040 as destructor with size 72, align 8;
  the paged one (0x6443410) names 0x29e2d90 with size 80, align 8. verify.py reads these from the
  node's .rela.dyn and .data.rel.ro.
- Both destructors switch on the state byte at +0x40. Unresumed (0): free the request name
  (capacity at +0, pointer at +8, alignment 1). Suspended (3): drop the awaited boxed future
  (data at +0x30, vtable at +0x38), then free it with its size and alignment.
- Linked relocation destinations, in field order, for both: jemalloc dealloc GOT slot 0x64df4a0
  (three times) and _Unwind_Resume 0x63f0a50.

## Source

harness/ is an unchanged copy of the batch-4 harness. Its outer async block in myinner
(async move { self.inner(request, marker, label).await }) produces these drops: the stand-in
has the same captured fields, so the destructor body follows. The harness emits no separate drop
for by_name_b and by_name_c; in the node the three vtables share 0x29e1040 too.

## Inferred or unresolved

- A destructor depends only on the future's layout and on which fields own memory. It does not
  show the poll body of these futures; the polls are not claimed here.
- Type and method names are inferred, as in batch 4.
- How this pair was found: a scan of direct call targets of registered info-api windows that have
  no registered window yet (0x29e1040 is called by the batch-4 wrappers, 0x29e2d90 by 0x2968470).
  The scan is a search aid, not evidence.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates (cargo +1.95.0 fetch --locked in
harness/). No captured code is executed.

    (cd research/work-items/RE-015-node115-info-api-request-future-drops && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-015-node115-info-api-request-future-drops/verify.py --rebuild --self-test
    python3 -m unittest tests.test_info_api_request_future_drops_115 -v
