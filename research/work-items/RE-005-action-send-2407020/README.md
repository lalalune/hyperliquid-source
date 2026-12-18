# RE-005 #3912 · Compact send writers at 0x2407020, 0x240a260 and 0x24139e0

Action-wire, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static inspection only. Which fields are shared among the three payloads,
and how does a field error affect later writes?

## Observations

The [enum census](../RE-005-i3912-action-enum-calls/operands.tsv)
locates all three calls in 0x2bd0ef0. The checker reads each 100-byte
call block, verifies the eight-byte payload adjustment, the four names
and lengths and the destination. It also checks all four names and the
callee in each compiled wrapper. All addresses below are ELF VAs.

| Variant | Call site | FDE | Half-open range | Raw equal | Equal outside relocations |
| --- | --- | --- | --- | --- | --- |
| SendAsset | 0x2bd17b1 | 0xd09270 | [0x2407020, 0x2407267) | 501/583 | 491/491 |
| AgentSendAsset | 0x2bd1c9d | 0xd097f4 | [0x240a260, 0x240a445) | 417/485 | 409/409 |
| SpotSend | 0x2bd2ea8 | 0xd0a964 | [0x24139e0, 0x2413b94) | 375/436 | 368/368 |

Each writer passes a count at +25 and calls 0x26101a0 at +31.
The following table gives byte offsets from each payload base in wire
order. A dash means the key is absent. The final column gives the shared
entry writer reached at each call.

| Key | SendAsset (9) | AgentSendAsset (7) | SpotSend (6) | Destination |
| --- | ---: | ---: | ---: | --- |
| signatureChainId | 144 | — | 72 | 0x2591d90 |
| hyperliquidChain | 184 | — | 112 | 0x25ba940 |
| destination | 0 | 0 | 0 | 0x2594450 |
| sourceDex | 24 | 24 | — | 0x2594450 |
| destinationDex | 48 | 48 | — | 0x2594450 |
| token | 72 | 72 | 24 | 0x2594450 |
| amount | 96 | 96 | 48 | 0x2594450 |
| fromSubAccount | 120 | 120 | — | 0x2594450 |
| nonce | 176 | 144 | — | 0x2590e90 |
| time | — | — | 104 | 0x2590e90 |

All 22 calls test rax and branch on nonzero to the return path at +50.
[census.py](census.py) checks each short or near branch, the field
pointer construction, key length and key bytes. All three reference
the closing brace and call 0x2317660. Their indirect syntax error call
resolves through 0x64e0b08 to 0x5c54800.

## Model and comparison

[driver.rs](driver.rs) uses the repository's U256, Chain, Text and Nonce
representations. Shared destinations support the grouping above.
Newtype names, the private definitions and whether amount and time have
distinct source wrappers are inferred. The [build](build.sh) specializes
the [borrowed compact profile](../RE-005-action-compact-25e68b0/) for
a shared delimiter routine and outlined struct fields. Each field retains
a fallible struct serializer. Substituting a map entry loses the first
result test in each writer and shrinks the bodies to 506, 426 and 386
bytes respectively.

[Object bytes](bodies.bin) and [records](census.json) cover three
relocation-qualified FDEs and zero raw-equal ones. The 59 masked
operands are 28 PC32, 28 PLT32 and three GOTPCREL fields of four bytes
with addend -4. Both object and linked code agree with the node outside
these fields. The checker resolves all operands. CIE and FDE instruction
streams and ranges agree, excluding CIE distance and start PC. No LSDA
or vtable operand was found in these writers. Replay rejects truncation
and flips a bit at each position, checking each fixed byte for rejection
and each relocation for changed destination.

Both fresh builds must agree exactly. In a second checkout the four
adjacent entry functions linked in a different order. Saved replay allows
that ordering and Rust symbol hash suffix changes. It checks the common
block base, code adjacency, FDE order, object hashes, relocation tables,
unwind and one-to-one sharing. It omits the variable linked entry hashes
and the linked hashes of the map controls from cross-checkout equality.
The raw control hashes remain pinned.

The header and delimiter helpers differ in length. The four compiled
entry helpers have 2,519, 821, 598 and 870 bytes against 479, 384, 532
and 486 in the node. Syntax agrees outside relocations. Its unwind,
deeper helper closure and final data and relocation placement remain
open. No helper or component gate credit.

## Replay

Linux x86-64, Rust 1.95.0, binutils 2.42, Python 3 and pyelftools 0.33.
The [offline log](offline.log) records two builds with one locked
dependency directory. Run at repository root. Neither the captured node
nor the compiled probe runs.

```sh
s=research/work-items/RE-005-action-send-2407020
export CARGO_TARGET_DIR="$PWD/work/margindeps"
bash "$s/build.sh" work/senda
bash "$s/build.sh" work/sendb
python3 -B "$s/census.py" --builds work/senda work/sendb
python3 -B "$s/census.py"
python3 -B -m unittest tests.test_action_wire_evm_pretty_115 tests.test_action_wire_enum_calls_115
(cd "$s" && sha256sum -c MANIFEST.sha256)
```

Add --write to the two-build command to refresh evidence.
Initial registration uses `python3 -B "$s/register.py"` and `make catalogue`.
