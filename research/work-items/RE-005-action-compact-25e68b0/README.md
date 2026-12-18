# RE-005 #3912 · Compact LiquidateAction at 0x25e68b0

Component action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
`artifacts/node/115/hl-node`. Reference 9cd2205810 plus the
[pretty JSON comparison](../RE-005-action-liquidate-25e63d0/).
Static analysis only. How does the compact writer close the two
request variants and propagate a failed map write?

## Evidence

The [dispatcher census](../RE-005-i3912-action-enum-calls/operands.tsv)
identifies the LiquidateAction operand at +6547 in 0x2bd0ef0.
The call at 0x2bd2882 follows a payload pointer increment of eight and
four name pairs, Action, Liquidate, type and liquidate. The checker
reads those references from both the caller and a compiled wrapper.
FDE 0xd2c188 spans [0x25e68b0, 0x25e6f8b) in ELF virtual addresses.
The neighboring pretty writer at 0x25e63d0 has different call targets
and extent. It receives no credit here.

All offsets below start at 0x25e68b0. The header at +39 calls
0x26101a0 with a count of three. The user and defaultLiquidator entries
at +122 and +168 take offsets 32 and 52. The request key and three
nested names use the string escape helper at 0x25bf330.

| Path | Evidence |
| --- | --- |
| Isolated | The first word equals 0x8000000000000002. +485 advances the payload by eight. +560 calls 0x25a0dc0 with asset. Its +172 reads a dword and +177 calls 0x243bf10, also used by the pretty asset helper. |
| Isolated end | +565 checks the result. +574 checks the compound tag, with the invalid path reaching +1730. The state at +590 selects whether to write the inner brace at +612. The outer brace at +632 uses the same fragment writer, 0x2317660. |
| Cross | After the branch at +367, the key is liquidator_to_assets. Equality with 0x8000000000000001 at +918 selects null. Otherwise +951 calls 0x24a41f0. A nonzero result at +956 returns via +1056 before any closing braces. |
| Cross end | The stores at +981 and +1012 each write 0x7d after an independent capacity check. Both variants share the final brace store at +1043. Twenty reserve calls in this FDE go to 0x231e050. |

These comparisons describe valid Rust values. The private types, map
representation and exact source-level split between serializer methods
remain inferred.

## Implementation and comparison

[driver.rs](driver.rs) adapts the MIT pretty probe. [profile.py](profile.py)
specializes a private serde_json 1.0.154 source copy for borrowed writers.
[fields.rs](fields.rs) keeps the writer borrowed across the variant
prefix and the optional field. Isolated ends via the struct variant
formatter, while Cross leaves two objects for the caller to close.
The single-byte append reserves space and initializes the spare byte
before setting the length. The control uses a standard slice append.
The control's two calls to Vec::append_elements at +969 and +982
replace the two inline capacity paths and give 1,653 bytes. Neither
control nor helpers are registered.

[Raw compiler bytes](bodies.bin) and [comparison](census.json) cover one
relocation-qualified FDE, zero raw-equal bodies. Two builds agree at
1,577/1,755 raw positions and 1,567/1,567 fixed positions. Only 32 PLT32,
13 PC32 and two GOTPCREL fields of four bytes each with addend -4 are
masked. The linked references are checked separately. The CIE and FDE
range and instructions match after excluding the CIE distance and start
PC. Neither side has LSDA. Truncation is rejected. A one-bit change at
each fixed byte breaks the comparison and each operand change moves
the resolved address.

The escape, map, syntax and panic bodies agree outside relocations.
The 418-byte address entry differs at +34..38 and +67..73. The header,
asset entry, fragment and reserve helpers differ in size. The serde_json
diagnostic is at 768:42 in the node and 790:42 in the probe. Syntax LSDA,
deeper calls and final data placement remain open. No vtable operand
was identified. No component gate change. Next isolate the asset entry
with an inline u32 serializer while preserving the caller's result check.

## Build path control

Fresh dependencies in a second checkout shifted linked addresses in
the compact comparison even with identical unlinked payload bytes.
Both LiquidateAction probes now remap the checkout path when compiling
dependencies and the driver. This change preserves the payload hashes
and keeps the linked checks enabled. The two fresh builds must be
identical, including symbols. Comparison with the saved build allows
only the trailing Rust 17h plus 16 hex digits and E to vary in .text._ZN
relocation names. The full prefix and pattern of distinct instances
must agree. This covers the change in dependency metadata when the
path in RUSTFLAGS changes. All original names are in census.json.
There is no additional byte mask.

## Reproduce

Linux x86-64 at the repository root with Rust 1.95.0, binutils 2.42,
Python 3 and pyelftools 0.33. Both driver builds use the same locked
dependency directory. [Offline log](offline.log) includes the two builds,
comparison, controls and focused tests. No probe or captured ELF was run.

```sh
p=research/work-items/RE-005-action-compact-25e68b0
export CARGO_TARGET_DIR="$PWD/work/remap30"
bash "$p/build.sh" work/remap30a
bash "$p/build.sh" work/remap30b
python3 -B "$p/census.py" --builds work/remap30a work/remap30b
python3 -B "$p/census.py"
python3 -B -m unittest tests.test_action_wire_evm_pretty_115 tests.test_action_wire_enum_calls_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Add --write to the two-build command to refresh the evidence.
Initial registration uses `python3 -B "$p/register.py"` and `make catalogue`.
