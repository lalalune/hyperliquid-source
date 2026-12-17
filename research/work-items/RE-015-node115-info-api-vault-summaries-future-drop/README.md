RE-015 / 3921: destructor of the vault-summaries request future
================================================================

- Component: info-api
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: the complete FDE 0x29e9e00..0x29e9eb1 matches outside its relocation fields. Newly
  registered. No progress gate is requested. This packet adds no harness: verify.py builds the
  committed batch-6 harness in place and pins its source digests.

| FDE | Rebuilt symbol | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x29e9e00..0x29e9eb1 | drop_in_place of the mylib::small_vault_summaries future (RE-015-node115-info-api-identity-batch-6) | 177 | 165 | 12 | 0 |

Numbers come from verify.py; offline.log holds the recorded run.

## Observed

- Batch 6 matched the async body 0x2969340 of this future. The node calls 0x29e9e00 directly from
  0x2975bd8, 0x2977521 and 0x29ebcf7, futures that embed it; verify.py checks these call sites.
  The same three caller families call the two-query reply destructor 0x29ea1e0.
- Relocations: jemalloc dealloc (GOT slot 0x64df4a0) and _Unwind_Resume 0x63f0a50, one node
  address per rebuilt symbol.

## Inferred or unresolved

- A destructor depends only on the future layout and on which fields own memory; the poll is
  claimed by batch 6, not here. Names are the harness names and are inferred.
- Found by comparing unregistered FDEs with harness drop glue (search aid, not evidence).

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates of the batch-6 harness. No captured
code is executed.

    (cd research/work-items/RE-015-node115-info-api-vault-summaries-future-drop && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-015-node115-info-api-vault-summaries-future-drop/verify.py --rebuild --self-test
    python3 -m unittest tests.test_info_api_vault_summaries_future_drop_115 -v
