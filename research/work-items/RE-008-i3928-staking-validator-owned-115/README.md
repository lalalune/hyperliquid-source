# RE-008 / #3928 · CValidatorState owned MessagePack writer

Staking Slice B, bx_wcpz3wf6_agent-3. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe base `abd82ee87a558e83110b06b167e5dcd156233835` plus the
[borrowed writer](../RE-008-i3928-staking-validator-borrowed-115/README.md).
Can the second validator_to_state call be reproduced with its distinct
writer ABI? Scope is this packet, fp-staking, registry pins and generated
outputs. No gate changes.

## Observations

In ELF coordinates, the field writer references validator_to_state at
0x3d35f0e and calls the collector at 0x3d36009. In that collector
(0x418c940), the call at 0x418ce4b reaches 0x3c39cf0. The .eh_frame
record at section offset 0x1ac498 spans 0x3c39cf0..0x3c3a005.

* Encoder byte +27 selects 0x83 or 0x93. The header goes directly into
  the buffer described by capacity, pointer and length at +0, +8, +16.
  There are eight growth calls, for the header, three key markers and
  payloads, and the final boolean.
* The named path emits register_time as overlapping immediate stores.
  Calls at 0x3c39da2 and 0x3c39e1c pass Time and row addresses +0 and +12
  to 0x419a5c0. Either error bypasses the rest of the record.
* The other keys use 16-byte loads at 0x3c39de8 and 0x3c39e60 with
  overlapping immediate tails. The verifier compares all 23 bytes of
  last_signer_change_time and all 19 bytes of delegations_blocked
  against rodata. At +24 the boolean selects 0xc2 or 0xc3 for 0x3d52310.

## Interpretation and limits

The [field visitor](../../../src/node115-staking-field-visitors/src/lib.rs)
supports the CValidatorState interpretation. The MIT probe uses the
retired writer's Vec model and the borrowed packet's error and call
interfaces. The first key can retain the header data pointer while the
allocation stays unchanged. Growth refreshes pointer and length. Calls
to the time writer invalidate the cached pointer. Each raw write
initializes reserved bytes before publishing the new length.

The default optimization build produced 791 bytes. Disabling LLVM load
partial redundancy elimination and common instruction hoisting reproduced
the separate mode and length reads. These are probe settings. Extra call
sites keep arguments generic. Time values use layout stand-ins and opaque
calls. The marker helper models the fixed markers only. Helper bodies, full
row layout, unwinding and the component denominator remain open.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12, pyelftools 0.33, rustc 1.95.0.
Two independent builds agreed. Three pytest checks include two Rust fixtures.
All 789 single-byte changes, symbol substitutions, literal corruption, the
default optimization build and six source variants were rejected. Changing
only the first letter of either long key preserves the function bytes and
fails the literal check.

```sh
p=research/work-items/RE-008-i3928-staking-validator-owned-115
python3 "$p/verify.py" --rebuild
python3 -m pytest -q -p no:cacheprovider -s "$p/test_owned.py"
objdump -d -Mintel --start-address=0x3c39cf0 --stop-address=0x3c3a005 artifacts/node/115/hl-node
```

Proof of change: One previously uncovered FDE, zero raw-equal, one
relocation-qualified, zero unmatched. [records.json](records.json) gives
740/789 raw and 729/729 non-relocation bytes equal. [body.bin](body.bin)
holds the unmodified STT_FUNC. Eleven PLT32 calls and four PC32 references
have four-byte fields and addend -4. The shared validator comparator
checks six distinct bindings in both directions. No jump table.

Runtime logs: [offline.log](offline.log) records comparison, controls and
fixture results. All node checks were static.
