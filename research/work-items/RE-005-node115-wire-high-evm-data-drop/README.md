# RE-005 · Owned SendToEvmWithData cleanup

Issue #3912, action-wire. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are original ELF virtual addresses. Static analysis only.

## Where the ownership changes matter

The [owned payload analysis](../RE-010-i3912-payload-owned-checks/README.md)
identifies a 32-byte data value at payload offset 0x60. Its receiver at
0x442d000 calls 0x44e2cd0 at 0x442d39a and 0x442d3fd. Separately, the
Action destructor at 0x57a9cd0 subtracts 0x86, substitutes index 20 for
underflow, decrements and checks the result against 89. Slot 74 of its
90-entry table at 0x93161c selects the arm for variant 75 at 0x57a9e78.
It skips the eight-byte tag and tail-jumps at 0x57a9e88 to 0x57ad040.
The verifier checks both receiver calls, the dispatch entry and tail.

The independently authored Rust probe uses the decoder's existing field
types with an owned `bytes::Bytes` for data. Compile-time checks bind its
32-byte size, offset 0x60 and address encoding at 0xb4. The decoder's
string-backed `SendToEvmWithDataAction` in the same build is a negative
control. Its 111-byte drop has five direct allocator references. Both
target cleanups have four and then a dynamic release. This comparison
covers the owned representation. It leaves the text decoding and
conversion to owned bytes open.

## Comparison

| Target FDE | Bytes | Raw equal | Equal outside fields |
| --- | ---: | ---: | ---: |
| 0x44e2cd0..0x44e2d41 | 113 | 97 | 97/97 |
| 0x57ad040..0x57ad0b1 | 113 | 101 | 97/97 |

Both windows are rust-core dependencies. Two relocation-qualified, zero
whole raw-equal. One unchanged Rust STT_FUNC supplies both comparisons.
At +20, +41, +62 and +83 the four-byte GOTPCREL fields follow indirect
calls. Every compiled RELA entry names `_rjem_sdallocx` with addend -4.
The target displacements all select GOT 0x64df4a0. Both ELF images'
RELATIVE entries resolve to the compared allocator bodies, with the
target at 0x635de30. The allocator comparison excludes its four operands.
The [vote packet](../RE-005-node115-wire-high-vote-drop/README.md)
describes the ELF reader and the CFI and LSDA comparison.

After the four text fields the code loads the vtable at +0x60, pointer
at +0x68 and length at +0x70. It passes the address of the ownership
word at +0x78 to the method at vtable +0x20. The linked implementation
from vendored bytes 1.11.1 reproduces this calling convention. This
indirect jump has no static relocation. The runtime vtable instance,
concrete release method and exact original wrapper remain unknown.
There is no credit for the allocator, callers or any component gate.

## Offline replay

Use Linux x86-64, Python 3.12 with pyelftools 0.33, GCC 13 and Rust
1.95.0 (59807616e 2026-04-14). Both clean builds use an empty Cargo
home, locked vendored dependencies, Rust 2021, ThinLTO, opt-level 3,
16 units, overflow checks and tikv-jemallocator 0.6.0 with stats and
profiling. The verifier rejects changes in each image to each of the
four GOT references, the vtable load, method slot, ownership-word
offset and final jump. The tests also check field count and kind.

```sh
p=research/work-items/RE-005-node115-wire-high-evm-data-drop
python3 "$p/verify.py"
python3 -m unittest -v tests.test_wire_high_evm_data_drop_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See `offline.log` for the replay and tests and `records.json` for both
views of each relocation, raw mismatches, helper hashes, caller sites
and negative controls. `bodies.bin` holds only the compiled function.
