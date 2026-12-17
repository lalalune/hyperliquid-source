# RE-015 / #3921 / Cancellation during cache computation

Agent `bx_f8vypmgd_agent-4`, Slice B. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. Can two identical object sections
be assigned to their own query cleanup paths?

| Parent poll | Cleanup call | Child FDE | Rebuilt query |
| --- | --- | --- | --- |
| 0x2969340 | 0x2969891 | 0x29ebd90..0x29ebe1a | compute_small_vault_summaries |
| 0x2a6a7e0 | 0x2a6a81b | 0x2aa8b30..0x2aa8bba | outcome_meta_compute |

Both children test state 3 at +24, read data and vtable pointers at +8
and +16 and conditionally destroy the boxed operation. Zero-sized storage
needs no free. The indirect call at +27 has a cleanup pad at +85. The
object and node call-site tables agree for each child.

Each unlinked 138-byte section has 126 raw-equal bytes. Only four-byte
GOTPCREL fields at +75 and +126 and a PLT32 field at +134 differ. The
destinations are the `_rjem_sdallocx` slot at `0x64df4a0` and
`_Unwind_Resume` at `0x63f0a50`. No literal or jump table is referenced.
There are two relocation-qualified FDEs and no raw-equal FDE.

The two Rust bodies are identical. Assignment follows the distinct
relocations at +1362 and +60 in the rebuilt poll sections. Each poll
matches the archived unlinked section hash and relocation fields. The
node's call at the corresponding field selects the child. The verifier
rejects exchanging the method names or their parents. The batch 11
vault model alone gave a 1,141-byte parent with its cleanup at +1095,
which fails the 1,409-byte caller check.

At base `0c86a07296` the inline registry held failed Rayon comparisons
1091 and 1152. Both survive under `prior_candidate`. The two replacements
add 276 qualified Info API bytes and zero new whole-node extents. No
credit for callers. Concrete boxed operations, full unwind metadata,
source names, the component denominator and identity remain open.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, rustc 1.95.0, opt-level 3, ThinLTO and
  overflow checks. The verifier builds the batch 6 sources (`38abb98224`)
  with 16 codegen units and vendored chrono and num-traits, and batch 8
  (`5f4d2375f5`) with edition 2024 for mylib. Other crates use edition 2021.
  The locked offline batch 11 workspace supplies tikv-jemallocator 0.6.0.
- Proof of change: [records.json](records.json) preserves the raw differences,
  source hashes, masks, caller and unwind evidence. [bodies.bin](bodies.bin)
  contains the two unlinked compiler sections.
- Runtime logs: [offline.log](offline.log) records the rebuild, eight
  counterexamples and pytest. No captured code ran.

~~~sh
python3 research/work-items/RE-015-i3921-info-api-compute-drops-115/verify.py --rebuild --self-test
python3 -m pytest -q tests/test_info_api_compute_drops_115.py tests/test_audit_i3929_harness_same_extent_census_115.py
(cd research/work-items/RE-015-i3921-info-api-compute-drops-115 && sha256sum -c MANIFEST.sha256)
~~~
