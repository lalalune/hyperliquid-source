RE-015 / 3921: destructor of the two-query reply body
=====================================================

- Component: info-api
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: the complete FDE 0x29f2e20..0x29f2ec7 matches outside its relocation fields. Newly
  registered. No progress gate is requested.

| FDE | Rebuilt symbol | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x29f2e20..0x29f2ec7 | drop_in_place of myinner::Body | 167 | 139 | 28 | 0 |

Numbers come from verify.py; offline.log holds the recorded run, the control and the diagnostics.

## Observed

- The two-query reply 0x29698d0 (matched in RE-015-node115-info-api-identity-batch-5) calls
  0x29f2e20 at two cleanup sites; verify.py counts both direct calls.
- The destructor frees five strings, an optional string at +0x78 and a string at +0xa0, each
  with jemalloc dealloc (GOT slot 0x64df4a0, seven relocations).
- The optional string is tested with mov rax,rsi; neg rax; jo; jae: free only when the capacity
  is neither 0 nor the None value. Batch 5 left this function open because its build tests the
  same field with test; jle (162 B against 167 B).

## What decided the code

- harness/ is the batch-5 harness with one added line, codegen-units = 16 in the release profile.
  The type Body is unchanged.
- rustc merges codegen units smaller than its minimum size only when codegen-units is not set.
  The small harness crate mylib then becomes one unit, RawVec<u8>::drop is inlined into the
  destructor before ThinLTO, and LLVM uses the capacity range to fold the test into test; jle.
  With the line, RawVec<u8>::drop stays in another unit (External) and the destructor keeps the
  two-value test. offline.log shows both placements (-Zprint-mono-items, diagnostic only) and
  verify.py --control rebuilds without the line: 162 B, no match.
- The node's own crate is far larger, so its units are not merged either way. The setting
  reproduces the partition; it says nothing about the node's Cargo profile.
- The same setting changes the two-query reply 0x29698d0 (1429 B against 1400 B, logged), so
  that function stays with the batch-5 build. Each packet claims only what its own build matches.

## Inferred or unresolved

- Type and field names are inferred, as in batch 5. The meaning of the fields is unknown.
- How it was found: the scan for unregistered direct call targets of info-api windows. The
  neg/jo/jae form also appears in the node-runtime wave7 rebuild, whose Cargo profile sets
  codegen-units = 16; that led to the setting.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates (cargo +1.95.0 fetch --locked in
harness/). No captured code is executed.

    (cd research/work-items/RE-015-node115-info-api-reply-body-drop && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-015-node115-info-api-reply-body-drop/verify.py --rebuild --control --self-test
    python3 -m unittest tests.test_info_api_reply_body_drop_115 -v
