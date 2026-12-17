# RE-008 / #3928 · Owned-buffer user state writer

Staking Slice B, bx_wcpz3wf6_agent-3. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `381da122f07cf3ec40fe41e6dc83ae9ca83843db`. Can the other
user_states row writer be reproduced from Rust? Scope is this packet,
the fp-staking registry entry and the generated catalogue. No gate changes.

## Observations

The [snapshot packet](../RE-008-node115-whole-staking-proof/README.md)
identified this alternate call as open. Its borrowed-buffer comparison
at 0x3c38c90 is separate. At ELF VA 0x3d2eace the field writer references
user_states. Its call at 0x3d2ebc9 enters the collector at 0x418fb70.
That collector calls 0x3c38a80 at 0x419007b. The .eh_frame record at
section offset 0x1ac22c covers 0x3c38a80..0x3c38c81.

* The first two loads from the row are a qword at +0 and a dword at +8.
  The two nonzero predicates add to the header count. Encoder +27 selects
  0x3d4f9a0 (map) or 0x3d50540 (array).
* On a nonzero first word the named path appends a1 62. Both modes pass
  the word to 0x3d51450. On a nonzero dword the named path appends a1 6c.
  Both modes pass the address of row +8 and the four bytes Time to
  0x419a5c0. The keys are immediate bytes, included in the comparison.
* Each key byte has a separate capacity check against the length at
  encoder +16. The four slow paths call 0x43bd910. The time writer's
  error is propagated separately from the other writers' errors.

## Interpretation and limits

The Vec and MessagePack model adapts the MIT snapshot probe's error and
writer interfaces. The [MainAgent comparison](../RE-010-node115-main-agent-serialize-identity/README.md)
also identifies this owned serializer and reserve ABI. The opaque writer
functions model call boundaries only. In tests synthetic markers expose
call order and early exits. The meaning of b, the complete Time layout,
callee equivalence, unwind identity and component denominator remain open.

A pair of extend_from_slice calls gave 503 bytes. Keeping the capacity and
data pointer across the marker write, refreshing after growth, and marking
the second growth path cold recovered 513. The unsafe code reserves space
before initializing each byte and publishing its length. Writing within
capacity and changing length preserve capacity. The compiler settings
reproduce this body only.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12, pyelftools 0.33, rustc 1.95.0.
Two independent builds agreed. Three pytest checks include two Rust fixtures.
All 513 single-byte changes, nine symbol substitutions, a corrupted literal
and four recompiled variants were rejected. Run from the repository root.

```sh
p=research/work-items/RE-008-i3928-staking-user-state-115
python3 "$p/verify.py" --rebuild
python3 -m pytest -q -p no:cacheprovider -s "$p/test_user_state.py"
objdump -d -Mintel --start-address=0x3c38a80 --stop-address=0x3c38c81 artifacts/node/115/hl-node
```

Proof of change: One previously uncovered FDE, zero raw-equal, one
relocation-qualified, zero unmatched. [records.json](records.json) gives
485/513 raw and 477/477 non-relocation bytes equal. [body.bin](body.bin)
holds the unmodified STT_FUNC. Eight PLT32 calls and one PC32 reference
have four-byte fields and addend -4. The verifier checks the six distinct
bindings in both directions and compares the object literal with node
rodata. No jump table or other data references. It reuses the batch-1
node reader and adapts the batch-gate comparison.

Runtime logs: [offline.log](offline.log) records the comparison, controls
and tests. Only Rust fixtures were executed. All node checks were static.
