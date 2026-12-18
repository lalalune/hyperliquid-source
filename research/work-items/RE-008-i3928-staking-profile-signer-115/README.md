# RE-008 / #3928 · Current signer by validator address

Staking Slice B, bx_wcpz3wf6_agent-3. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe base `3ebc2cb5ab45510a305be24841c4cd3b8a5d6259`. This packet
tests whether the lookup used by the protected signer guard can be
rebuilt from the profile layout and the two L1Map search paths. Changes
cover this packet, fp-staking, registry pins and generated outputs.

## Observations

The [protected signer analysis](../RE-008-node115-staking-crate-map/protected-signer/README.md)
identifies the call at ELF VA 0x3d3b0b7. Its GOT slot 0x64e4f48 resolves
to the .eh_frame extent 0x3c3f5a0..0x3c3f77d. The caller tests the
result word against 0x1a2.

* The lookup selects a map at +0xd0. In the tree path 0x3c3f641 compares
  20 bytes via memcmp. Keys begin at node +0x3d0 and values at +8 with
  stride 88. The child array starts at +0x4b0.
* The other path calls 0x4554cb0 at 0x3c3f6a5. A hit must pass the
  length test against +0xe8. The head at +0xe0 and capacity at +0xd0
  convert the logical index to a physical row of 112 bytes. The value
  begins at row +24.
* Both hits pass a temporary tagged 0x95 to 0x3d08df0. Its table at
  0x7b89d8 sends index 0x95 minus 0x3d to the pop/return sequence at
  0x3d08faa. The lookup copies four bytes from value +76 and sixteen
  from +60 to output +18 and +2 respectively. It returns tag 0x1a2.
  On a miss only the 0x95 tag is meaningful. The other copied bytes
  are unspecified.

## Interpretation and limits

The [inverse lookup](../RE-008-i3928-staking-owner-lookup-115/README.md)
supports identifying the 20 bytes as the current signer. The MIT probe
uses its profile layout and the L1Map search pattern from
[batch 20](../RE-008-node115-staking-identity-batch-20/probe.rs).
An eager ok_or accounts for the cleanup on success. A separate profile
accessor lets rustc reproduce propagation of the error envelope. Folding
that accessor into the query produces 443 bytes. Unread fields are opaque.
The drop implementation models a call boundary. Only the observed dispatch
arm was traced. No callee identity, full error layout, CFI equivalence or
component denominator is claimed. The identity gate stays open.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12, pyelftools 0.33, rustc 1.95.0.
The verifier builds twice, checks the caller and helper extents and
rejects every single-byte mutation, all symbol substitutions, five
source variants and a single codegen unit. Rust fixtures cover empty
maps, a wrapped deque, tree descent and keys differing in the last byte.

```sh
p=research/work-items/RE-008-i3928-staking-profile-signer-115
python3 "$p/verify.py" --rebuild
python3 -m pytest -q -p no:cacheprovider -s "$p/test_signer_of.py"
objdump -d -Mintel --start-address=0x3c3f5a0 --stop-address=0x3c3f77d artifacts/node/115/hl-node
```

Proof of change: One previously uncovered FDE, zero raw-equal, one
relocation-qualified, zero unmatched. [body.bin](body.bin) is the
unlinked STT_FUNC. [records.json](records.json) records 467/477 raw
and 465/465 non-relocation bytes equal. One GOTPCREL at +0x50 and two
PLT32 fields at +0x106 and +0x14a are four bytes each with addend -4.
The comparator verifies three distinct destinations and symbols,
including memcmp's dynamic binding. The function references no literals
or jump tables. The verifier adapts the signer lookup and batch-1 readers.

Runtime logs: [offline.log](offline.log) preserves the comparison,
negative controls and tests. The node was inspected statically.
