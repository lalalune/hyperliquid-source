# RE-005 · #3912 · JSON byte strings in three evmRawTx paths

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `94bd1f6ec2c50003ccf8494d2e2864accd97ed45`. Addresses are ELF VAs.

## Evidence

- Change types: non-ui
- Test results: [Offline run](offline.log) on this change over the base above. Two fresh rustc invocations using the same locked dependency build agree. The same-length control differs at 20 fixed positions. Both pass the output tests.
- Proof of change: [Rust source](writer.rs), [unlinked section](writer.hex), [compiler symbols and fields](compiler.json), [per-call comparison](comparison.json) and [tests](../../../tests/test_action_wire_evm_json_115.py). Three previously unregistered FDEs, 625/705 bytes raw agreement and 621/621 outside relocation fields. Zero whole raw matches.
- Runtime logs: [Build and static replay](offline.log). Only the independent Rust tests ran. No captured process, transaction, key or live input was used.

## Which writer does the data field use?

The earlier [dispatcher analysis](../RE-005-i3912-action-enum-calls/README.md)
identified the EvmRawTxAction struct by name. Here we follow arm 8 to the
actual JSON string writer on each of the three indented paths. The earlier
[EVM packet](../evm-json-bytes-writer-115/README.md) found the lowest
writer via a different caller. We replay its formatter, lowercase alphabet,
scalar and vector instruction witnesses and allocator relocations.

| Dispatcher | Payload | Value writer | Hex formatter | String escape | Reserve | Raw bytes |
| --- | --- | --- | --- | --- | --- | ---: |
| 0x2bc95f0 | 0x29aaed0 | 0x25ce7e0 | 0x2a315b0 | 0x25bf330 | 0x231e050 | 208/235 |
| 0x36aef70 | 0x44b0f90 | 0x467f1e0 | 0x4592490 | 0x46708b0 | 0x43bd910 | 207/235 |
| 0x4d81e00 | 0x4f08800 | 0x50b45f0 | 0x58603e0 | 0x50a3510 | 0x5963a10 | 210/235 |

Each dispatcher references Action, EvmRawTx, type and evmRawTx before the
call at +6651. Each 574-byte payload references EvmRawTxAction and data.
At +163, `66 c7 04 30 3a 20` writes the colon and space. At +177,
`48 8b 7b 08 48 8b 73 10 4c 89 fa` loads the pointer, length and serializer
before the E8 at +188. No return-value test intervenes before setting the
formatter flag. All three caller bodies agree after displacement masking.
Exploratory whole-arm builds included a 591-byte form. The callers and
dispatchers receive no credit from this packet. The [three exclusions](../RE-005-i3912-action-compiler-windows/README.md)
remain in force.

## Compiler comparison and limits

The independent [writer](writer.rs) takes a slice and a projection of the
output slot. It borrows the vector before allocating the prefixed text,
then writes the quoted value. Only the successful in-memory write is
modeled. The helper that calls const-hex stays out of line. A displayed
number shares the escape path and a second vector type keeps the reserve
layout arguments live. These are compilation choices. The node's original
types, ownership, flags and crate boundaries remain unknown.

Each writer is one complete 235-byte FDE compared with one unmodified Rust
STT_FUNC. Only the compiler's five PLT32 and two GOTPCREL fields are masked,
four bytes each, addend -4. The [reuse check](../RE-005-node115-reuse-callee-audit/README.md)
compares all seven sites with the lowest copy. Each other copy reaches
the same deallocation slot twice and the same unwind PLT entry. Its four
other calls reach functions of the same extent with only RIP-relative or
direct branch displacements changed. These separate callee checks give no
extra byte credit. The allocator slot resolves to 0x635de30 and the PLT
uses the dynamic symbol _Unwind_Resume. Deeper calls, LSDA, allocation
failure, actual runtime dispatch and original linkage remain open.

A control taking a full serializer also emits 235 bytes but moves the first
call displacement from +27 to +24 and agrees at only 187/207 fixed bytes.
The output checks cover empty input, leading zeros, all 256 byte values,
block boundaries and extension of an existing vector with and without
capacity. Tests corrupt both call edges, the slice setup, the tag, the key,
the writer and every operand. The comparison conservatively charges the
shared JSON and hex code to vendored dependencies under action-wire. No
first-party or identity gate changes.

## Replay

Use the locked RE-010 harness with Rust 1.95.0, one codegen unit for the
probe, ThinLTO, optimization level 3 and overflow checks enabled. The script
selects serde 1.0.229, serde_json 1.0.154, const-hex 1.20.0 and
tikv-jemallocator 0.6.0. Run from the repository root in a fresh output
directory with the repository Python dependencies installed.

```sh
p=research/work-items/RE-005-i3912-action-evm-json
bash "$p/build.sh" work/evm-json
python3 -B "$p/verify.py" --builds work/evm-json
python3 -B "$p/verify.py"
python3 -B -m unittest -v tests/test_action_wire_evm_json_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The next comparison is the complete referring payload, including its key
writer and indentation path. An isolated value write cannot distinguish
compact and indented formatters.
