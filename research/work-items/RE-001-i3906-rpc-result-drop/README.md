# RE-001 / #3906 — Shared JSON-RPC result cleanup

Does the large converter at 0x5bdbf30 dispose of the same serialization
result as the owned constructor? Baseline 6f8d71e0f7, foundation, Linux
x86-64 node #115, ELF virtual addresses. The pinned SHA-256 is in records.json.
Static Capstone x86-64 detail mode, no target execution.

The [original Rust build](../RE-001-node115-jsonrpc-raw-value/README.md)
registered the constructor and serializer but left helper 0 unregistered.
Reuse its unchanged rustc 1.95.0 ThinLTO section at objects.bin[706:999].
Both the objects and records have pinned digests. The constructor relocation
at +81 names that precise Result drop section. No new compilation is claimed.

| Caller | Serializer | Output | Test | Error cleanup |
| --- | --- | --- | --- | --- |
| 0x5bdbdd0 | 0x5bdbe07 | rsp+8 | 0x5bdbe16 | 0x5bdbe20 |
| 0x5bdbf30 | 0x5bdcb99 | rsp+32 | 0x5bdcba3 | 0x5bdcbb4 |

Both call 0x5bda160 and test the first word of the output slot. In the
constructor jne skips cleanup. In the converter je reaches cleanup and
the nonzero path jumps over it after loading the second word. Each error
path passes the original output slot to 0x5bdd700. This ties the second
site to the same owned result despite the inverted branch. It does not
identify all variants of the converter or register either caller here.

The complete 293-byte FDE matches 275 bytes directly and all 269 outside
the five allocator fields and unwind transfer. Verify the GOT addend,
LSDA bytes and each destination. One bit flip per byte must break the
comparison or change a resolved target. A follow-up could check the
converter's code dispatch independently of this cleanup.

With the indexed artifact, Python 3.11+ and Capstone 5 from the root run

    python3 research/work-items/RE-001-i3906-rpc-result-drop/verify.py
    PYTHONPATH=tests python3 -m unittest test_rpc_result_drop_115
