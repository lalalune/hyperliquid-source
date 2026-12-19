# RE-001 / #3906 — Shared capture stores at two execution-state sites

Linux x86-64 node #115, foundation, base eff444ae72. ELF virtual addresses,
SHA-256 in records.json. RE-001-node115-foundation-lock-shared matched the
scopes and kept these two callers as supporting evidence. Can an independent
Rust probe isolate the allocation layout and explain the different calls?

| Caller | Value at rsp+ | Location | Store | Scope |
| --- | --- | --- | --- | --- |
| 0x2af76af | 0x138 | 0x6448190 | 0x2502370 | 0x29dd5e0 |
| 0x4dff610 | 0x320 | 0x649cd28 | 0x5ab1c00 | 0x4f22400 |

Both callers advance rdi by 16. The distinct location objects resolve to
node/src/consensus/execution_state.rs at 153:30. Both stores allocate 48
bytes, initialize two counts to one, copy 32 bytes and pass the new Arc
in the capture. The returned pointer has its strong count decremented.
The two slow releases use the same slot resolving to 0x5a8baa0.

An external payload crate retains the slow release across the crate
boundary. Varying only its vector stride from five to six expands the
failure cleanup and shifts the last two relocations by three bytes.
The control is 224 bytes. With stride five, the same 221-byte object
matches both FDEs, 400/442 raw and 394/394 outside compiler fields.
The verifier checks all twelve destinations, four GOT addends and all
442 one-byte mutations. The allocator follows RE-001-i3906-nested-row32.
The opaque scope only models the transfer. The protected operation and
actual payload contents remain open.

From the root with the indexed target, Python 3.11+, Capstone 5 and Rust
1.95.0 for x86_64-unknown-linux-gnu run

    python3 research/work-items/RE-001-i3906-arc-stores/verify.py
    PYTHONPATH=tests python3 -m unittest test_arc_stores_115

The verifier compiles temporary rlibs and ThinLTO objects. Neither the
target nor the probe is executed.
