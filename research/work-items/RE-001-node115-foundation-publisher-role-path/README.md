RE-001 #115: the publisher path of a node role (0x1549610)
==========================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**1 new window, 324 bytes (0x1549610..0x1549754). The compiled function has the same length as the FDE, and every byte
outside the 17 relocation fields is equal (256 bytes; 257 raw-equal bytes).** The repository matcher
(RE-002-node115-elf-json-struct-readers `match`) also checks the referenced data (the 51-byte literal, the
`&str` static holding `validator-publisher`, the format template) and names the imported functions. Both builds,
16 and 1 codegen units, give the same body (offline.log).

Source (harness/b/src/lib.rs):

    fn role_dir(role: NodeRole) -> String {
        match role {
            NodeRole::Visor => "validator-publisher/visor_staging_NOT_READY_FOR_USE".to_string(),
            _ => format!("{}/{}", VALIDATOR_PUBLISHER, role),
        }
    }
    pub fn publisher_path(role: NodeRole, n: u64) -> String {
        let dir = role_dir(role);
        format!("{}/{}", dir, n)
    }

Observations
------------

- #115 reaches 0x1549610 only through GOT slot 0x64e1038, from node-runtime 0x15a27d4 and 0x15a30f2: a call across
  crates. The owner table (RE-001-node115-function-owners) lists it as `component:foundation` (inventory, lead
  class); it lies among base helpers at 0x154xxxx. Registered under foundation.
- `cmp sil,3` selects the literal; the other arm formats the `&str` static at 0x63fdcb8 (`validator-publisher`,
  19 bytes) with `<&T as Display>::fmt` (0x15ebba0) and the role with GOT slot 0x64e1040 = 0x1553730, the l1-shared
  `NodeRole` Display whose jump table writes bridge-voter, reference-oracle-publisher, outcome-voter, visor
  (indices 0..3). The outer `format!` uses `<String as Display>::fmt` (0x15433a0) and `<u64 as Display>::fmt`.
- Callees (offline.log): of the 9 referenced functions the build defines 6; 5 have the body of the compiled
  function. The sixth, `<NodeRole as Display>::fmt`, does not: the harness version is 119 bytes, #115's 106. It is a
  callee, already registered by another packet, and not claimed here.

Negative result
---------------

- Writing the `match` inline in `publisher_path` (`--features base/inline`, the control build) gives 324 bytes too,
  but differs in 8 bytes at +0x8: it spills `role` before `n`; #115 spills `n` first. With the separate (inlined)
  helper `role_dir` the order is #115's. This narrows the source shape; the helper's real name is not known.

Inference and unknowns
----------------------

- Names (`publisher_path`, `role_dir`, `VALIDATOR_PUBLISHER`) are invented. What `n` stands for is not known.
- The allocator is jemalloc through tikv-jemallocator's inline wrapper (harness/m/src/main.rs), as in other packets.

Reproduce
---------

    research/work-items/RE-001-node115-foundation-publisher-role-path/build.sh BUILD/pp16 16
    research/work-items/RE-001-node115-foundation-publisher-role-path/build.sh BUILD/pp1 1
    research/work-items/RE-001-node115-foundation-publisher-role-path/build.sh BUILD/ppc 16 --features base/inline
    python3 research/work-items/RE-001-node115-foundation-publisher-role-path/replay.py BUILD/pp16 BUILD/pp1
    python3 research/work-items/RE-001-node115-foundation-publisher-role-path/replay.py --control BUILD/ppc
    python3 research/work-items/RE-001-node115-foundation-publisher-role-path/replay.py
    python3 research/work-items/RE-001-node115-foundation-publisher-role-path/register.py

Without a build, `replay.py` and tests/test_foundation_publisher_role_path_115.py recheck the retained body against #115.
