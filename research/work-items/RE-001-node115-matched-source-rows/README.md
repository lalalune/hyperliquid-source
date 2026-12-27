# RE-001: byte windows for two functions whose source is already on main

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only; nothing was
executed. Two earlier packets hold source and the bytes that rustc 1.95.0 makes from it, but no window was registered.
This packet compares those stored bytes again, without their own scripts, and checks what each field of the target names. Both
harnesses were also built again on 2026-12-26 on a Mac with `-Clinker=true`; the bodies agree with #115 in the same bytes.

| Function | Bytes | Raw equal | Relocation bytes | Other | Source | Units |
|---|---:|---:|---:|---:|---|---:|
| `0x3671530` margin band of an oracle price | 489 | 458 | 32 | 0 | `RE-001-i3922-margin-band-3671530` | 1 |
| `0x298a000` JSON writer of a signed legacy transaction | 322 | 278 | 44 | 0 | `RE-001-i3922-evm-rpc-tx-sig-flatten-298a000` | 16 |

All five numbers and all five texts that the harnesses use are the ones #115 has at the same field.

Build options differ. The harness of `0x298a000` sets only `opt-level`, `lto` and `codegen-units`, so its body was compiled without overflow checks; the harness of `0x3671530` sets
`overflow-checks = true`. Whether overflow checks change the bytes of `0x298a000` is not tested. This packet holds no log of the two builds of 2026-12-26. The header comment of the
`0x298a000` harness was changed after them; no code line changed.

## What the equal bytes do not prove

- **Callees are bound by place only.** All callees in both harnesses are stand-ins with other bodies than the node's:
  `0x3c43150` and `0x36dae30` in the first, `0x2961fa0`, `0x25b3530`, `0x250efb0` and `0x2595d80` in the second.
- The names of types, fields and functions are descriptions, not names read from the node.
- In `0x3671530` only the tag `0x64`, the asset index and the size of the error type are known. Its other variants are invented.
- Where the text of `0x298a000`'s harness comes from is not recorded in its packet. The order of the signature fields and the
  duplicate of the parity in `yParity` and `v` are those of the public crates alloy-primitives and alloy-consensus (MIT OR Apache-2.0),
  whose serde code this function is an instance of. The harness does not use those crates.
- No component is proved. `0x3671530` has one caller, `0x38b97a0`, whose own component is undecided (margin table, oracle and order book
  locations around it); risk is a guess. `0x298a000` has one caller, `0x22d9da0`; foundation follows its callee `0x2961fa0` and its crate.

`python3 -B research/work-items/RE-001-node115-matched-source-rows/verify.py --controls` repeats the comparison ([offline.log](offline.log)). `bodies.bin` holds the two stored bodies one after the other.
