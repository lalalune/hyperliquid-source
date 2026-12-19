# RE-002 #11389 · four partial windows equal to the RE-011 evm-rpc build

Static Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. No node, visor or probe execution.

## Result

Four windows, 831 B, relocation-qualified, not raw-equal. They replace four same-extent partial rows
(node115-i3929-hse2-1451e90, -hse2-29e8140, -hse2-2a03780, -hse-2f1ea20) whose candidates came from other
builds and other element types. All four keep component foundation and get dependency vendored-crates.

| start | bytes | function |
| --- | ---: | --- |
| 0x1451e90 | 130 | hashbrown RawTable<(Address, AccountOverride)>::reserve_rehash hasher closure, FbBuildHasher<20> |
| 0x29e8140 | 224 | <RawTable<(Address, AccountOverride)> as Drop>::drop |
| 0x2a03780 | 224 | the same drop, second copy |
| 0x2f1ea20 | 253 | <&jsonrpsee_types::error::ErrorObject as Debug>::fmt |

## Observations (offline.log, build.log)

- The bodies come unchanged from the pinned build of research/work-items/RE-011-i3922-evm-rpc-server-macro
  (alloy-rpc-types-eth 2.1.1, alloy-primitives 1.6.1, jsonrpsee 0.26.1, rustc 1.95.0, ThinLTO, 16 codegen
  units). That packet registered other functions of the same build, not these four.
- Found by comparing every function of that build with the 101 partial node115 windows of the catalogue at
  642cbabb80 (scan.py, scan.log)
  (same length, equal outside relocation fields): these four are the only hits.
- 0x1451e90: the hse2 candidate differed in the two element-size immediates (0xd8 here). Its address is taken
  by the lea at 0x145171f inside the registered RawTable<(Address, AccountOverride)>::reserve_rehash 0x14514a0.
- 0x29e8140 and 0x2a03780 both call 0x29ef890, which this build also emits equal as
  drop_in_place<AccountOverride> (registered there by RE-002-node115-state-map-drop).
- 0x2f1ea20 references the strings ErrorObject, code, message and data through its relocation fields.

## Limits

- Relocation fields are compared as fields; their target values come from #115, not from a link.
- The two drop copies are separate functions in #115 (2 and 21 direct callers); both are credited once each.

## Reproduce

    bash research/work-items/RE-002-node115-rpc-build-partials/build.sh work/rpcb
    python3 research/work-items/RE-002-node115-rpc-build-partials/census.py
    python3 tools/run_tests.py --only tests/test_rpc_build_partials_115.py

build.sh needs crates.io (cargo vendor). census.py without arguments needs only the target and pyelftools;
its output equals offline.log. New code is MIT.
