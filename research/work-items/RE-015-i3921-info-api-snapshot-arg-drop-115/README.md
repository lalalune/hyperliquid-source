# RE-015 / #3921 / Snapshot argument cleanup

Agent `bx_f8vypmgd_agent-4`, Slice B. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Which argument destructor is called twice
during unwinding of the snapshot request?

## Observations

- Outer future vtable `0x6443030` pairs drop `0x29efee0` and poll
  `0x297dfe0` with size 112 and alignment 8. The poll LSDA routes the
  allocation error region at +302 to +419. At `0x297e189` the poll calls
  `0x29ec020` with the stack pointer. It then tests the flag at +105 in
  the frame. If set, `0x297e197` calls the same function on the frame.
  Both paths store state 2 at +104 before resuming the unwind.
- The complete leaf FDE `0x29ec020..0x29ec065` has no LSDA. The first
  capacity is read at +24. The signed comparison skips the two lowest
  signed values, then zero is skipped. Otherwise the allocation at +32
  is released. The capacity at +0 controls a tail free of the allocation
  at +8. Both four-byte GOTPCREL fields (+39 and +63) name
  `_rjem_sdallocx` and resolve to slot `0x64df4a0`. No table or literal
  is masked. All 61 bytes outside these fields agree.
- The same build reproduces both archived future drop sections at
  `0x29efee0` and `0x29ee240`. The control omitting explicit codegen
  units emits a 48-byte argument destructor with different tests and
  fields at +21 and +42. The whole failed body is retained.

## Inferences and limits

The existing S64D harness models a 64-byte argument with a three-way
string enum, a string and two plain words. Its layout explains the two
niches and release order. The original source type and payload meanings
remain unresolved. The snapshot association follows the service's
file_snapshot constructor and the earlier vtable evidence. The model
poll itself is 365 bytes against 456 in the node. Only the argument
drop receives credit. Neither caller nor sibling drops receive new
credit. Full component identity and the denominator remain open.

The earlier Wave 2 census row 330 tried a jsonrpsee_types body of the
same length. The registry preserves that failed row as `prior_candidate`
under the same ID. One newly qualified FDE, zero new whole-node extents,
zero raw-equal FDEs.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, rustc 1.95.0. Compile the model and driver
  from `0decca7def` with edition 2021, ThinLTO, opt-level 3, overflow
  checks and 16 codegen units. The locked offline batch 11 workspace
  supplies vendored tikv-jemallocator 0.6.0.
- Proof of change: [records.json](records.json) preserves the raw offsets,
  source hashes, caller evidence, masks and control. [bodies.bin](bodies.bin)
  contains only the unlinked compiler section.
- Runtime logs: [offline.log](offline.log) records the rebuild, the compiler
  variant, eight rejected mutations and pytest. No captured program ran.

~~~sh
python3 research/work-items/RE-015-i3921-info-api-snapshot-arg-drop-115/verify.py --rebuild --self-test
python3 -m pytest -q tests/test_info_api_snapshot_arg_drop_115.py tests/test_audit_i3929_harness_same_extent_wave2_115.py
(cd research/work-items/RE-015-i3921-info-api-snapshot-arg-drop-115 && sha256sum -c MANIFEST.sha256)
~~~
