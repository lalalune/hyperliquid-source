# RE-015 / #3921 / Settled-question reply cleanup

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Agent `bx_f8vypmgd_agent-4`, Slice B. Addresses are ELF VAs. Which cleanup
layout explains both the rejected reply and the outgoing map-drop edge?

## Result

One previously unregistered FDE, `0x29e1400..0x29e1441`, matches the whole
`drop_in_place<Question>` compiler section. Of 65 bytes, 53 agree raw.
All 12 differences are inside the three compiler relocation fields.
The already registered Rust map helper is checked solely as callee evidence.
It receives no new credit. Neither comparison uses placed operands.

## Observations

- The batch 11 service poll calls this destructor at `0x297582c` on the
  settled-question path. The verifier checks the call against the node,
  the poll's Rust relocation and the full FDE.
- The initial capacity word's signed-minimum niche returns without cleanup.
  Otherwise the code skips either zero-capacity allocation, frees nonempty
  allocations using pointer fields +8 and +0x20, and tail-jumps on +0x40.
  The two GOTPCREL fields at +27 and +48 point to the allocator slot
  `0x64df4a0`. The PLT32 field at +61 selects `0x24722c0`.
- With the batch 11 model's two 64-bit map fields the outer destructor
  still matches. The independent wide control reproduces that false lead.
  It emits exactly the same 65 bytes and a different 845-byte map destructor.
  With two 32-bit fields the linked jump selects the 730-byte map destructor.
  Its 706 non-relocation bytes all agree with the existing helper FDE.
- The helper references the same allocator slot four times and the
  `unwrap_failed` GOT slot at `0x64df830`. Its PC32 location record at
  `0x642fba8` agrees with the linked harness including the full 95-byte
  rustc path ending in `alloc/src/collections/btree/navigate.rs`, line 600,
  column 48. All six helper fields are listed separately in the record.
  The verifier checks a one-to-one mapping across both bodies.

## Inferences and limits

The model uses two strings, sixteen plain bytes and a map in an optional record.
The map's allocation layout is constrained. Other key/value types can yield
the same destructor. The names, actual payload semantics and source-level types
remain open. Keeping both Clone and drop reachable in the library with two
codegen units reproduces the section split. No Clone equivalence is claimed.
A drop-only trial at four units agreed on the caller but reordered two pairs
of independent moves in the helper. No such differences are accepted here.
The full component denominator and identity gate remain open.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, rustc 1.95.0 and GNU nm. The verifier uses the locked
  offline batch 11 build from `e3e3cf9f6e` for vendored tikv-jemallocator 0.6.0,
  then compiles [question.rs](question.rs) and [main.rs](main.rs) with ThinLTO,
  opt-level 3, overflow checks and 2/16 codegen units. It repeats with `--cfg wide`.
- Proof of change: [records.json](records.json) includes raw differences, source hashes,
  the control result, masks and destinations. [bodies.bin](bodies.bin) and
  [helper.bin](helper.bin) contain unlinked compiler sections.
- Runtime logs: [offline.log](offline.log) records the rebuild, six rejected mutations,
  the compiled control and pytest. No captured executable ran.

~~~sh
python3 research/work-items/RE-015-i3921-info-api-question-drop-115/verify.py --rebuild --self-test
python3 -m pytest -q tests/test_info_api_question_drop_115.py
(cd research/work-items/RE-015-i3921-info-api-question-drop-115 && sha256sum -c MANIFEST.sha256)
~~~
