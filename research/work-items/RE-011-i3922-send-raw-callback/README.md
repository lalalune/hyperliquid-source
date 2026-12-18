# RE-011 · #3922 · Request callback for eth_sendRawTransaction

Slice A, Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Agent bx_kg44v4m7_agent-4. New code is MIT.

## Question and evidence

Which functions construct and release the future polled at 0x16b3dd0?
The owned inventory listed these five FDEs as unattributed. The method
name load at 0x17512f3 and call at 0x1751305 lead to 0x16b3c40, which
loads the callback descriptor at 0x6409120. The registration, poll and
shared helpers earn no additional credit.

| ELF VA | Inferred role | Bytes | Raw equal | Relocations | LSDA ranges |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x16b3d20 | Shared call | 171 | 145 | 7 | 4 |
| 0x16b60b0 | Consuming call shim | 229 | 191 | 10 | 5 |
| 0x16b85b0 | Handler future drop | 311 | 279 | 8 | 4 |
| 0x16ba1b0 | Captured context drop | 16 | 12 | 1 | 0 |
| 0x16ba380 | Request future drop | 296 | 242 | 14 | 6 |

The callback descriptor has size and alignment 8. Both shared call slots
resolve to 0x16b3d20. The consuming shim also releases the captured Arc
on return and on unwind. Both call paths clone the context and allocate
136 bytes. They return the descriptor at 0x6409150, which pairs the
request destructor with the Batch 10 poll and specifies alignment 8.
The request destructor calls 0x16b85b0 at 0x16ba3a0. The poll calls it
at 0x16b4280 and 0x16b46cf. The handler destructor tests state at +48,
releases the boxed future in state 3, then releases parameters and the
context as it does in state 0.

## Offline replay

From the repository root with Python 3, pyelftools and rustc 1.95.0,
run the following commands. The verifier uses the locked Batch 4 support
crate, Batch 7 RPC types, vendored bytes 1.11.1 and the Batch 10 model.
It replaces the function-pointer entry with callback.rs to instantiate
the two call paths. The original poll must still compile byte-for-byte.

```sh
p=research/work-items/RE-011-i3922-send-raw-callback
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild
python3 -m pytest -q tests/test_evm_rpc_i3922_send_raw_callback_115.py
```

The build uses Rust 2021, -O, overflow checks, 16 codegen units, ThinLTO
and saved objects. No executable runs. records.json retains raw differences
and compiler relocations. All 863 bytes outside 40 four-byte fields agree
and 869 of 1,023 agree raw. All 13 symbols bind bijectively. Only the
future descriptor is referenced as data by the five functions. Both
descriptors are checked word by word against object relocations and
ELF dynamic relocations. There are no literal or switch-table operands.
All 19 LSDA call ranges and landing pads agree.

The controls in offline.log change Arc ownership in two ways. Keeping an
extra reference across suspension changes the outer drop even at equal
extent. Each function also rejects a flipped opcode, truncation and a
changed destination that passes a mask-only comparison. Swapping the
poll and destructor is rejected.

## Limits

These specializations are attributed by the method-specific callback,
concrete request poll and handler links. The unused argument, server
contents and response implementation remain model assumptions. The
Batch 10 inner HTTP future is opaque. Helper bodies, indirect calls,
unwind actions, CFI and the 0x17480e0 poll remain outside the comparison.
No component gate or full denominator changes.
