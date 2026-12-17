# RE-015 / #3921 / Cancellation of boxed Info API requests

Agent `bx_f8vypmgd_agent-4`, Slice B, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. Which destructor handles a suspended
outer request at each of the six constructor cleanup calls?

| FDE start | Wave 2 representative | State byte | Node vtables | Allocation sizes | Cleanup calls |
| --- | --- | ---: | ---: | --- | --- |
| 0x29ecf10 | w0_u64 | +41 | 16 | 48, 64 | 0x297c6c5, 0x297c7ea, 0x297c860 |
| 0x29ef5f0 | wa_a20_p32 | +61 | 18 | 64 | 0x297c8f8 |
| 0x29f0250 | wa_a40_u64 | +81 | 1 | 88 | 0x297c9a8 |
| 0x29f1580 | wa_u64_r32v2 | +49 | 3 | 56 | 0x297c751 |

Each full FDE is 137 bytes. The state displacement at byte 7 distinguishes
all four. In state 3 the code reads data and vtable pointers at +0 and +8,
calls the optional drop function and frees nonzero-sized storage. Other
states return directly. The exception table routes the indirect call to
the cleanup at +84. Its second row has no landing pad.

The compiler emitted GOTPCREL fields at +74 and +125 for `_rjem_sdallocx`
(slot `0x64df4a0`) and PLT32 at +133 for `_Unwind_Resume` (`0x63f0a50`).
These four-byte fields are the only exclusions. No literal or table is
referenced by relocation. All 500 other bytes agree. No raw-equal FDE.
The verifier decodes the six calls and 38 RELATIVE drop/poll pairs from
the target independently of the earlier constructor placement packet.
It checks linked sizes and alignments against the node. Sharing a drop
does not determine the poll implementation, response type or argument.

At base `1013880ca0` the inline registry held failed Rayon candidates from
census rows 1092, 1096, 1099 and 1103. Each stays under `prior_candidate`
with its original ID and evidence. This qualifies 548 Info API bytes
without adding compared whole-node extents. The full component denominator,
indirect callees, complete unwind equivalence and identity remain open.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, rustc 1.95.0 and GNU nm. The verifier compiles
  the Wave 2 library and driver from `8c6b5e5015` with edition 2021,
  opt-level 3, overflow checks and ThinLTO. The locked offline batch 11
  build supplies vendored tikv-jemallocator 0.6.0.
- Proof of change: [records.json](records.json) preserves full bounds, hashes,
  vtable layouts, poll addresses, LSDA rows, masks and raw differences.
  [bodies.bin](bodies.bin) contains only unlinked compiler sections.
- Runtime logs: [offline.log](offline.log) records the rebuild, twelve
  cross-comparisons failing at byte 7, nine mutations and pytest.
  No captured program ran.

~~~sh
python3 research/work-items/RE-015-i3921-info-api-outer-drops-115/verify.py --rebuild --self-test
python3 -m pytest -q tests/test_info_api_outer_drops_115.py tests/test_audit_i3929_harness_same_extent_census_115.py
(cd research/work-items/RE-015-i3921-info-api-outer-drops-115 && sha256sum -c MANIFEST.sha256)
~~~
