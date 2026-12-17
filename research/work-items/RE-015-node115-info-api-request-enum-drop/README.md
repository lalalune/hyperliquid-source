RE-015 / 3921: destructor of the InfoRequest enum
=================================================

- Component: info-api
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: the complete FDE 0x29eed70..0x29eede2 matches outside its relocation fields, and its
  44-entry jump table at 0x600e60 has the same targets (as offsets from the function start) as
  the table in the linked harness binary. Newly registered. No progress gate is requested. This
  packet adds no harness: verify.py builds the committed batch-9 harness in place and pins its
  source digests.

| FDE | Rebuilt symbol | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x29eed70..0x29eede2 | drop_in_place of myinner::request::InfoRequest (RE-015-node115-info-api-identity-batch-9) | 114 | 102 | 12 | 0 |

Numbers come from verify.py; offline.log holds the recorded run.

## Observed

- The node calls 0x29eed70 directly from 0x297552d, 0x297753f and 0x29ebd1f, the same three
  caller families that call the batch-6 and batch-5 future destructors 0x29e9e00 and 0x29ea1e0;
  verify.py checks these call sites.
- Relocations: the jump-table lea (node 0x600e60, a .rodata section of the rebuilt function) and
  two jemalloc dealloc GOT loads (slot 0x64df4a0). The function has no landing pad.
- Jump table: 44 signed 32-bit entries (variant index after niche decoding, cmp 0x2b). verify.py
  reads the table of the node and of every linked copy of the rebuilt glue in the harness binary
  and requires equal offsets; they pick one of three code paths (no-op, drop one String at +8,
  drop a String at +0x18 and then one at +8).

## Inferred or unresolved

- A destructor depends only on which variants own memory and where; the variant names and the
  other payloads are the batch-9 harness names and are inferred. The equal jump table shows the
  enum has 44 niche-encoded variants with the same owning/non-owning pattern in each slot.
- Found by comparing unregistered FDEs with harness drop glue (search aid, not evidence).

## Reproduce

Requires rustc 1.95.0 on Linux x86-64, binutils nm and the locked crates of the batch-9 harness.
No captured code is executed.

    (cd research/work-items/RE-015-node115-info-api-request-enum-drop && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-015-node115-info-api-request-enum-drop/verify.py --rebuild --self-test
    python3 -m unittest tests.test_info_api_request_enum_drop_115 -v
