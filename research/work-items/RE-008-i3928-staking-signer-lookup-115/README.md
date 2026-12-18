# RE-008 / #3928 — Does chain membership use the signer or the owner?

Staking Slice B, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `51380396669285a5593aaed6525116922d3c9dec` had no window at
`0x3c3a3f0`. This packet adds one Rust comparison and its fp-staking row.
No gate changes.

## Observations

The complete ELF VA range `0x3c3a3f0..0x3c3a6f2` is the 770-byte
.eh_frame FDE at section offset `0x1ac55c`. GOT slot `0x64e6470` selects
this function. See [the vote caller](../RE-008-digest-quorum-vote-insert-115/README.md)
and [profile layout evidence](../RE-008-node115-staking-crate-map/protected-signer/README.md).

The scan selects storage at state +0xd0. In ring storage it advances by
112 bytes and compares the 20 bytes at row +0x54 against argument three.
The tree loop calls Iter::next at 0x3c3a583 and compares value +0x3c.
A match in either path copies 20 bytes from the **key** at 0x3c3a620,
passes the chain byte to the selector and searches its returned tree
using those copied bytes. Exhaustion and a failed membership search both
return false at 0x3c3a6dd. The latter never resumes the profile scan.

## Inference and comparison

I interpret the value field as current signer and the key as validator owner.
The selector name describes its use here. The exact policy and contents of
the chain-specific set remain open. The local iterator is adapted from
`src/node115-base/src/l1_map.rs` with inline iteration and the normal library
B-tree step. Profile padding models only the measured offsets and stride.
The LLVM inlining threshold keeps the step out of line and is a build choice.
Returning an Option from an intermediate lookup before membership gave a
770-byte near miss with a reordered owner copy. Testing membership immediately
on the first hit reproduces all 758 non-relocation bytes.

Of one selected FDE, zero are raw equal, one relocation-qualified, zero
unmatched. The unlinked object has 758/770 raw equal bytes. Only four bytes
per RELA field are excluded. The PLT32 at +0x194 resolves to the registered
B-tree iterator at 0x37c8560. GOTPCREL at +0x246 selects 0x64e5be8
(RELATIVE to 0x46f3fc0) and +0x262 selects 0x64dfb50 (memcmp GLOB_DAT).
There are no literal, table or other data relocations. The external selector
is an ABI assumption. No callee, unwind, whole-component or ELF equivalence
is claimed. A next question is whether the separate owner query at
0x3c3d240 returns the same first matching key.

## Evidence

Change types: non-ui

Test results: From repo root on Linux x86-64 run the following. Rustc 1.95.0,
Python 3.12 and GNU binutils were used. The verifier uses the batch-1 ELF
reader, compiles twice and checks the full object symbol against its saved
bytes, every destination and the controls in records.json and offline.log.

```sh
p=research/work-items/RE-008-i3928-staking-signer-lookup-115
python3 "$p/verify.py" --rebuild
python3 -m pytest -p no:cacheprovider -q -s "$p/test_lookup.py"
objdump -d -Mintel --start-address=0x3c3a3f0 --stop-address=0x3c3a6f2 artifacts/node/115/hl-node
```

Proof of change: [records.json](records.json) preserves the raw difference
offsets and object symbol bindings. Tests cover a wrapped deque, a large tree,
last-byte differences, empty maps, absent keys and duplicate signers.

Runtime logs: [offline.log](offline.log) includes the double build and three
rejected source variants. Only the Rust test fixture runs. No captured
runtime or chain data is used.
