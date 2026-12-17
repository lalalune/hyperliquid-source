# RE-008 / #3928 — Which address does the reverse signer lookup return?

Staking Slice B, bx_wcpz3wf6_agent-3. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `7dbc9411fbb7e79397b6e160d264704169e295f4`. This packet adds
the comparison and its fp-staking registry entry. All gates stay unchanged.

## Binary observations

The [mapped inventory](../RE-008-node115-staking-mapped-inventory/inventory.tsv)
lists this helper in the c_staking cluster. The .eh_frame record at section
offset 0x1ac758 spans 0x3c3d240..0x3c3d47d. The [vote store
call](../RE-008-digest-quorum-vote-insert-115/README.md) uses GOT slot
0x64e4f18, which the verifier resolves to this entry.

* The storage selector loads from state +0xd0. In the deque scan, the
  loads at 0x3c3d345 and 0x3c3d353 compare 16 and 4 bytes at offsets
  +0x54 and +0x64 in each 112-byte row. The second span handles wrap.
* The tree step at 0x3c3d3c3 returns a key and value. The comparison at
  0x3c3d3d1 uses value +0x3c and +0x4c. Both equality branches converge at
  0x3c3d45b, copying key bytes 16..20 then 0..16 into output +1. The tag
  becomes 1. Exhaustion at 0x3c3d457 sets the tag to 0 without writing
  the payload. The return register carries the output pointer in both cases.

## Interpretation and limits

The profile evidence and [membership scan](../RE-008-i3928-staking-signer-lookup-115/README.md)
identify the search field as the current signer and the returned key as its
validator owner. This function stops at the first matching profile and has no
chain membership check. The iterator follows the local L1Map implementation
in src/node115-base/src/l1_map.rs. Padding stands in for unobserved fields.
An explicit initialized output models the observed ABI. The original source
type is unknown. A direct array assignment changes ten bytes in the copy
even though the source-level behavior is the same.

One selected FDE, zero raw-equal, one relocation-qualified, zero unmatched.
The sole raw differences are the four bytes at +0x184, an unplaced PLT32
with addend -4. The verifier requires the exact Iter::next symbol and the
resolved target 0x37c8560, whose 540-byte digest is pinned independently.
There are no literal, table or additional data references. The local iterator
callee compiles to 508 bytes and remains a separate mismatch. No credit for
that body, unwind identity, or a full component denominator. The inverse
lookup at 0x3c3f5a0 remains separate.

## Evidence

Change types: non-ui

Test results: On Linux x86-64 run the following from the repository root.
The packet reuses the batch-1 ELF parser and the signer packet comparison
method. The two rustc 1.95.0 builds agree. The controls reject every single
byte mutation, symbol substitution and four source variants. Rust fixtures
exercise the layout, empty maps, wrapped deque, multi-level tree, duplicate
signers, last-byte mismatches and preservation of the previous payload.

```sh
p=research/work-items/RE-008-i3928-staking-owner-lookup-115
python3 "$p/verify.py" --rebuild
python3 -m pytest -p no:cacheprovider -q -s "$p/test_owner.py"
objdump -d -Mintel --start-address=0x3c3d240 --stop-address=0x3c3d47d artifacts/node/115/hl-node
```

Proof of change: [records.json](records.json) lists 569/569 equal
non-relocation bytes in the previously unregistered 573-byte body and
the exact binding. [body.bin](body.bin) contains the unlinked Rust symbol.

Runtime logs: [offline.log](offline.log) records the rebuild and test output.
Only synthetic Rust tests were executed. All node checks were static.
