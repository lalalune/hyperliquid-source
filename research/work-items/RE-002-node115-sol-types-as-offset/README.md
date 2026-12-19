# RE-002 #11389 · alloy_sol_types::utils::as_offset at 0x3897760

Static Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. No node, visor or probe execution.

## Result

One window, 119 bytes, relocation-qualified, not raw-equal: 2 relocation fields. It replaces the partial row
node115-i3929-hse2-3897760, whose candidate body came from the wave3 harness built with alloy-sol-types 1.7.3
and differed in one byte.

## Observations, see offline.log and build.log

- The only byte that differed from the old candidate is the immediate of mov cl at +110: 0x0d in the candidate,
  0x0c in #115. It is the tag of Result<usize, alloy_sol_types::Error> for Ok, so it equals the number of Error
  variants. alloy-sol-types 1.6.1 has 12 in src/errors.rs; 1.8.1 adds MemoryLimitExceeded, 13. 1.6.1 is also the
  only release that fits the crate panic locations in RE-002-node115-data-objects/crate-releases.json.
- as_offset is #[inline], so its body is compiled in the calling crate. In #115, Error::type_check_fail is inlined
  into it and const_hex::encode is called: call field +59 resolves to 0x4592620, registered as const-hex encode;
  lea field +66 resolves to the 14-byte string printed in offline.log.
- With const-hex 1.14.1 the harness gives a 119-byte body equal to #115 outside the 2 relocation fields.
  Control: the same harness with const-hex 1.20.0 gives an 83-byte as_offset that tail-calls a 192-byte
  type_check_fail, see build.log.
- The same body, calling another const_hex::encode copy, exists at 0x5bd9750. It is already registered by
  RE-001-node115-solidity-offset and is not credited here.

## Inference and limits

The const-hex result shows only that encode stays outlined and type_check_fail gets inlined with 1.14.1; it does
not by itself fix the const-hex version in #115. The harness uses rustc 1.95.0, opt-level 3, overflow-checks,
thin LTO, 16 codegen units and no custom allocator; as_offset allocates nothing itself.

## Reproduce

    bash research/work-items/RE-002-node115-sol-types-as-offset/build.sh work/solas
    python3 research/work-items/RE-002-node115-sol-types-as-offset/census.py
    python3 tools/run_tests.py --only tests/test_sol_types_as_offset_115.py

build.sh needs crates.io or a filled cargo cache. The census.py output equals offline.log.
Files: harness/ with Cargo.toml, Cargo.lock, src/main.rs; census.py for verify, --generate and the register
adapter; census.json, bodies.bin, build.sh, build.log, offline.log. New code is MIT.
