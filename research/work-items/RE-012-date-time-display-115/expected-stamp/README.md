# RE-001 #3906 Foundation timestamp type expectation

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base b2fcd7c93f1502ff7ff1b2e350ab049db5c0e4de. Independent MIT
src/node115-date-time-display/src/expected_stamp.rs.

## Evidence

Change types: non-ui

Proof of change: located-stamp stopped at OtherToken. The non-string
branch at 0x15962ee passes a previously unresolved expectation vtable
0x63ff4a0 in rdx to 0x15763b0 (see RE-002-node115-json-invalid-peek-link).
RELATIVE at +24 gives the complete formatter FDE [0x1560950,0x1560969).
It forwards a 32-byte literal to the formatter writer via its +24 slot.
Text VA minus 4096, data.rel.ro minus 8192, rodata identity.

Runtime logs: [offline.log](offline.log) records both complete FDEs,
versions, vtable bytes and local tests. [comparison.json](comparison.json)
contains compiler bytes, hashes, raw offsets and placement.

## Reproduce

From root with work/ present and Python Capstone 5.0.7, run

```bash
p=research/work-items/RE-012-date-time-display-115/expected-stamp
python3 "$p/replay.py" | diff - <(cat "$p/offline.log" "$p/comparison.json")
```

Test results: non-LTO 21 vs 25 bytes. With locked offline serde_core
1.0.229 from src/node-runtime and rustc 1.95.0 -O panic abort fat LTO,
two object emissions agree. Raw differences at 14..17 resolve via
one PC32 S+A-P to the unique compiler literal at 0x457c60. All 25
bytes agree without masks. Compiler vtable header and method relocation
agree. Shifted address and opcode mutations fail. A dynamic Expected
call emits the literal and propagates writer rejection. Only local
Rust runs. Initial make verify passed, catalogue-check reported stale
shared README.md before edits.

Controller candidate 0x1560950 length 25, independent implementation
of dependency behavior. No gate request. Writer implementations and
surrounding reader codegen remain open. Next consume this expectation
in the invalid-type reader and test error positions.
