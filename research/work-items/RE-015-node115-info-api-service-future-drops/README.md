RE-015 / 3921: destructors of the info service future and the values it holds
=============================================================================

- Component: info-api
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: six complete FDEs (774 B) match outside their relocation fields. No progress gate is requested. The packet adds no
  harness: verify.py builds the committed batch-11 harness in place and pins its source digests.

| FDE | Destructor of | Bytes | Before |
| --- | --- | ---: | --- |
| 0x29e1400..0x29e1441 | settled question reply | 65 | not compared |
| 0x29e9b80..0x29e9c0a | user role future | 138 | unmatched rayon_core candidate |
| 0x29e9c80..0x29e9d09 | deploy auction future | 137 | unmatched rayon_core candidate |
| 0x29ebca0..0x29ebd83 | service body future (56 states) | 227 | not compared |
| 0x29ebd90..0x29ebe1a | vault summary refresh future | 138 | unmatched rayon_core candidate |
| 0x29ec020..0x29ec065 | snapshot query | 69 | unmatched jsonrpsee_types candidate |

The four replaced rows came from RE-002-i3929-harness-same-extent-census. They credited no match, and they named a
dependency that the callers do not support.

Observed
--------

- The source that matched the service body 0x29738e0 (batch 11) also produces its destructor 0x29ebca0 without changes.
  The node vtable at 0x6441e80 holds 0x29ebca0 as drop entry and 0x29738e0 as poll entry.
- The 56-entry jump table of 0x29ebca0 (node 0x600a70) has the same offsets as the table in the linked harness binary.
- The matched service body names the destructors at 0x29e1400, 0x29e9b80 and 0x29e9c80 in its relocations; verify.py
  requires the same names here. All callees that both records share have the same name in both.
- Direct callers: verify.py checks the number of call sites per calling function for each of the six. 0x29ebd90 is called
  only by the vault summary poll 0x2969340. 0x29ec020 is called twice by the snapshot query poll 0x297dfe0.

Inferred or unresolved
----------------------

- Type and function names are those of the harness and are inferred. A destructor shows which fields own memory and where.
- The auction destructor has the same code as the harness destructor of any future that awaits one box at the same
  offset. The name comes from the service body relocations, not from the bytes.
- 0x29ec020 and 0x29ebd90 are not referenced by the service body. Their names rest on the callers above.
- 0x29e1400 is also called by 0x2a3a2c0, and 0x29ec020 by 0x2a41780. These two callers are not identified here.
- 0x2aa8b30 and 0x2c91c80 have the same code as 0x29ebd90 but are called from node code. They are not claimed.

Reproduce
---------

Requires rustc 1.95.0 on Linux x86-64 and binutils nm. The harness builds offline. No captured code is executed.

    (cd research/work-items/RE-015-node115-info-api-service-future-drops && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-015-node115-info-api-service-future-drops/verify.py --rebuild --self-test
    python3 -m unittest tests.test_info_api_service_future_drops_115 -v
