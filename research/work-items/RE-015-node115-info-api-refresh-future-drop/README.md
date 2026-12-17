RE-015 / 3921: destructor of the meta refresh future
====================================================

- Component: info-api
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: the complete FDE 0x2aabbc0..0x2aabd83 matches outside its relocation fields. Newly
  registered. No progress gate is requested. This packet adds no harness: verify.py builds the
  committed batch-8 harness in place and pins its source digests.

| FDE | Rebuilt symbol | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x2aabbc0..0x2aabd83 | drop_in_place of the mylib::refresh future (RE-015-node115-info-api-identity-batch-8) | 451 | 389 | 64 | 0 |

Numbers come from verify.py; offline.log holds the recorded run.

## Observed

- Batch 8 matched the refresh loop body 0x2a6a7e0. 0x2aabbc0 has the same harness future as its
  drop glue. The node references it from the relocated slot 0x64471f0 and from direct calls at
  0x2a90fcd and 0x2aef324.
- Its 16 relocations reach eight addresses. verify.py requires one node address per rebuilt
  symbol across the record and fixed anchors for the allocator and unwinder:
  _rjem_sdallocx 0x64df4a0, _Unwind_Resume 0x63f0a50, panic_in_cleanup 0x64df4c0, four distinct
  Arc::drop_slow instances through GOT slots 0x64dfdc8, 0x64e7130, 0x64dfdb8 and 0x64e6f18, and the
  optional timer destructor 0x2abc7e0 (registered by the tokio runtime-drops packet).

## Inferred or unresolved

- A destructor depends only on the future layout and on which fields own memory; the poll is
  claimed by batch 8, not here. The timer and shared handles are batch-8 stand-ins; which
  Arc payload each drop_slow instance frees is not shown.
- Found by comparing unregistered FDEs with harness drop glue (search aid, not evidence). The
  same search also found 0x29eed70 (InfoRequest drop, batch 9; it uses a jump table that is not
  compared yet) and 0x2e04bc0 (route handler future drop, batch 9; it calls node functions whose
  batch-9 stand-ins differ). Neither is claimed.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates of the batch-8 harness. No captured
code is executed.

    (cd research/work-items/RE-015-node115-info-api-refresh-future-drop && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-015-node115-info-api-refresh-future-drop/verify.py --rebuild --self-test
    python3 -m unittest tests.test_info_api_refresh_future_drop_115 -v
