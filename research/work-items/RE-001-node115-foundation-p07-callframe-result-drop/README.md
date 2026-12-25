RE-001 / issue 3906 · node 115 · enum drop glue next to the HyperEVM frame code, matched with layout-equivalent stand-in types (foundation-p07)
========================================================================================================================

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only: the captured binary is read, never executed. [offline.log](offline.log) holds the commands and
outputs behind every number here.

Result
------

| #115 FDE | Bytes | Raw-equal | Compiled body | Relocations |
| --- | ---: | ---: | --- | --- |
| 0x4355760 | 93 | 85 | `drop_in_place::<Result<G3, String>>` (drops.rs, stand-in types) | 3: `_rjem_sdallocx` GOT slot equal; 2 calls to declared stand-in callees |

All 81 bytes outside relocation fields are equal. The two variant drops are `#[inline(never)] Drop` stand-ins whose
bodies (14 B) differ from the #115 destinations 0x4356ea0 (171 B) and 0x4357a90 (256 B); each is checked only to start
a complete FDE.

Observations
------------

- The word at 0x0 is compared with 0x8000000000000002 (frees a byte buffer at 0x8/0x10), 0x8000000000000001 (tail-calls
  0x4356ea0 with rdi+8) and 0x8000000000000000 (drops a Bytes-layout value at 0x8 through vtable slot 4); any other value
  tail-calls 0x4357a90 on the whole value.
- 0x4357a90 drops a Bytes-layout value at 0x18 and then a Vec of 0x50-byte elements at 0x0 (each with a Vec of 32-byte
  elements and a Bytes value), the layout of revm 41 CallOutcome (output then precompile_call_logs). 0x4356ea0 is
  registered as an exact copy of a revm_interpreter drop (node115-xcopy-4356ea0).
- Only direct caller: 0x4343e97, inside the 22,684-byte function 0x433e7a0 (owner table: unknown), which also calls
  registered HyperEVM and revm drops (callers.py output in offline.log).

Inference and unknowns
----------------------

- The stand-in nests two enums that share one niche (G inside G3 inside Result), which gives the equality-compare
  decode of three consecutive niche values seen in #115. The real type names are not
  known; a shape like `Result<ItemOrResult<FrameInit, X>, String>` with X = { CallOutcome, Bytes } fits but is unverified.
- Component foundation, dependency rust-core (compiler drop glue), as for the sibling window 0x43565a0.

Reproduce
---------

    sh research/work-items/RE-001-node115-foundation-p07-callframe-result-drop/build.sh $TMPDIR/cfr
    python3 research/work-items/RE-001-node115-foundation-p07-callframe-result-drop/pack.py $TMPDIR/cfr
    python3 tools/run_tests.py --only tests/test_foundation_p07_callframe_result_drop_115.py

Toolchain: rustc 1.95.0, opt-level 3, overflow checks, thin LTO, codegen-units 16 (build.sh).
