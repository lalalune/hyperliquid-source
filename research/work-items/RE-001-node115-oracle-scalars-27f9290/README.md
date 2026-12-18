# RE-001 #3906 · Scalar-key map in SetReferenceOracleConfig

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference cd48e6e269. Which keys and row layout distinguish
the other map in the vote from the [string-key path](../RE-001-node115-oracle-changes-27d74b0/)?

## Evidence

[scalars.py](scalars.py) follows direct calls in the target and
resolves the derive strings through RELATIVE entries. All addresses
are ELF VAs. Each parent loads the 3-element
`VoteGlobalAction::SetReferenceOracleConfig` label. All three tuple
readers reach a reader referencing the 5-element
`UnvalidatedReferenceOracleConfigChange` label.

| Path | Parent and dispatch | Call | Complete visitor FDE [start, end) | Tuple → value |
|---|---|---|---|---|
| Buffered JSON | 0x213e700 → 0x21285c0 → 0x1fdf0c0 | 0x1fdf176 | [0x27f9290, 0x27f94eb) | 0x21e70d0 → 0x2062270 |
| Direct JSON | 0x1e11970 → 0x2d922e0 | 0x2d923d1 | [0x2809e10, 0x280a04b) | 0x1dc9cd0 → 0x1ecafc0 |
| Buffered MessagePack | 0x2181100 → 0x2121980 → 0x1fc2ab0 | 0x1fc2b37 | [0x28125e0, 0x2812849) | 0x21ea740 → 0x2100f20 |

The direct key decoder 0x2831210 reaches 0x1e22b00 and 0x1deb250.
Buffered JSON follows 0x2001d60 → 0x2749cc0 → 0x1fa6440 and
MessagePack follows 0x1ff8980 → 0x2749dc0 → 0x1f9e2f0. All four
variant readers reference the same table at 0x643ae70. The linked
entries are (0x5f68df, 10) and (0x4596a0, 8), spelling `usdtUsdcPx`
and `nativePx`. Each compiled reader's actual relocation leads to a
32-byte table with the same lengths and two absolute relocations to
those bytes. Distinct compiled contexts also resolve the tuple tables
0x64272e8 and 0x6421338 at slot +24 to 0x26a13d0, expecting a pair.

Each cleanup loop advances by 56. The signed JLEs at 0x27f93f0,
0x2809f50 and 0x2812750 skip deallocation for nonpositive buffer
capacity words. The buffered paths compare against 0x4924, the floor
of 1 MiB divided by 56. All three use the duplicate-key literal at
0x5f7454, growth slot 0x64e68f0 → 0x43bbe90 and vector drop 0x277b650.

## Implementation and comparison

The [probe](src/lib.rs) uses the RE-008 ReferenceOracleScalar and
change model with wave 5 SmallMap. Its adjacent tag generates the
owned Serde content paths. Tag names, exact original field types and
compiler partition are inferences. Seven codegen units gave 592, 560
and 626 bytes respectively. Eight units reproduce all three extents.

| Visitor | Raw equal | Outside relocation fields | Fields | Equal LSDA bytes |
|---|---:|---:|---:|---:|
| Buffered JSON | 549/603 | 547/547 | 14 | 28 |
| Direct JSON | 525/571 | 523/523 | 12 | 24 |
| Buffered MessagePack | 562/617 | 561/561 | 14 | 28 |
| Total | 1,636/1,791 | 1,631/1,631 | 40 | 80 |

Zero raw-equal functions, three distinct relocation-qualified bodies.
[census.json](census.json) records each four-byte PC32, PLT32 and
GOTPCREL field (addend -4), target, symbol, raw differences, hashes,
FDE, CFI and LSDA. [bodies.bin](bodies.bin) contains the original
compiled bytes. Two clean builds reproduce both files. The checker
rejects ±1 shifts, bit flips in every entry, stride, signed branch,
final call and both cap constants. For each masked field, changing
its low bit passes the byte mask and fails the destination check.

## Limits

[offline.log](offline.log) records the helper comparisons separately.
Tuple, key, variant, vector cleanup, growth and MessagePack custom
error comparisons give no additional credit. The shared builder at
0x2da6f50 is 3083 vs 449 bytes (source vs target). Value readers are
3842 vs 3743, 3287 vs 3348 and 5044 vs 4924 in table order.
JSON custom error 0x2e322d0 and peek_error 0x1d75420 also differ.
Other data, transitive calls, allocator bodies, final placement and
CIEs remain open. Next isolate builder inlining for the two-variant
key. No gate or denominator change.

## Reproduce

From the repository root with cached locked dependencies, Linux x86-64.
[check.sh](check.sh) uses rustc 1.95.0, ThinLTO, overflow checks and
saved objects. Passing a directory containing builds 1 and 2 replays
them. Neither probe nor target is executed.

```sh
p=research/work-items/RE-001-node115-oracle-scalars-27f9290
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" >work/scalars-replay.log
cmp work/scalars-replay.log "$p/offline.log"
```
