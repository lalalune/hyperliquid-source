# RE-007 #3920 · Upper PDI indexers and their panic sites

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6d9a55d447. Which Location belongs to each otherwise identical
getter? The [earlier placement](../RE-001-i3920-dex-registry-relocations/)
left this slot open because the code shape alone cannot tell.

## Evidence

Change types: non-ui

Proof of change: The first five existing 113-byte FDEs now use [unlinked object
sections](bodies.bin) and all 40 compiler RELAs. This retires 35 placed
fields and binds the remaining five. The five comparisons give 415/565
raw-equal bytes, 405/405 equal bytes outside relocations and zero fully
raw-equal functions. No new starts or acceptance gates.

Test results: Two fresh Rust 1.95.0 builds using the off-line lockfile
agree. Seven tests cover mutable writeback, adjacent entries and invalid
indices. All 1,665 one-bit changes and thirteen substitutions of the other
valid Location are rejected. The registry check requires the previous
unique interval in --prepare mode and the replacement on normal replay.

Runtime logs: [Offline log](offline.log) and [full comparisons](records.json)
record commands, raw mismatch offsets, symbols, coordinates, controls
and the subsequent upper audit. Run `python3 verify.py`,
`cargo +1.95.0 test --offline --locked --manifest-path probe/Cargo.toml`
and `sha256sum -c MANIFEST.sha256` in this directory. No captured code ran.

## Target observations

| Example call | GOT | Getter | Location | Line, column |
| --- | --- | --- | --- | --- |
| 0x54cdff3 | 0x64e79b8 | 0x4201750 | 0x6483e08 | perp_dex.rs 29, 29 |
| 0x538e1a9 | 0x64e6b10 | 0x42017d0 | 0x6483e20 | perp_dex.rs 34, 33 |
| 0x538e1be | 0x64e5aa8 | 0x446b2f0 | 0x648b990 | clearinghouses.rs 11, 29 |
| 0x556a802 | 0x64e7b20 | 0x446b370 | 0x648b990 | clearinghouses.rs 11, 29 |
| 0x50d3d40 | 0x64e6ad8 | 0x446b3f0 | 0x648b9a8 | clearinghouses.rs 17, 33 |

All five check the index against vector length. The two PerpDex entries
shift by nine. The clearinghouse entries multiply by 0x510. On success
the temporary error 0x156 is dropped, then the computed address returns.
Failure unwraps that same tag. The two groups reference different drop
functions (0x42320d0 and 0x44e0810) and Debug tables. The verifier checks
the actual FDE starts, vtable drop and format slots, size and alignment,
unwrap literal bytes, both panic slots and the unwind import. Four-byte
fields start at 32, 54, 61, 68, 82, 95, 103 and 109. Only these fields
are masked. Their signed displacements must resolve independently.

The [probe](probe/src/) uses four direct getter functions, including two with
mutable returns. The column difference agrees with the extra four
characters of the mutable lookup. Source paths and positions are
deliberately aligned. Names and mutability are hypotheses. The two
line-11 copies share the same source and every referent. The MIT error
projection comes from the [limits probe](../RE-007-node115-dex-registry-limits/probe/).
The row contents and helper implementations remain unverified.

## Asset lookup extension at base 8b6bc2955e

The same probe now inlines the checked lookups in four more existing
windows. Each divides the unsigned asset number by 10,000. The tests
exercise 9,999, 10,000, 19,999 and the first missing index at 20,000
for two houses. Each listed direct call is checked by decoding
from the caller FDE start.

| Call | FDE start | Vector | Panic line | Raw equal |
| --- | --- | --- | ---: | ---: |
| 0x590c1a5 | 0x55e9310 | rdi + 0x1330 | 11 | 112/139 |
| 0x5904445 | 0x55e93a0 | rdi + 0x7c0 | 11 | 112/139 |
| 0x5596883 | 0x5b00e50 | rsi | 11 | 106/133 |
| 0x5596a75 | 0x5b00ee0 | rsi | 17 | 106/133 |

The same eight fields occur 26 or 20 bytes later in each longer body.
The two state layouts use the same shared Location. The two vector
arguments differ at the panic Location. The extension retires 28 placed
fields and checks 32 destinations. It adds 436/544 raw-equal bytes and
416/416 equal bytes outside RELA across those four comparisons. The
first five unlinked excerpts remain unchanged. The first nine windows together
check 851/1,109 bytes equal raw and 821/821 equal outside RELA.

## Asset-first selectors at base cbee23d373

Four additional direct callers pass the asset in rdi and the state
in rsi. Each 139-byte function takes the same unsigned quotient as
the state-first variants. The new tests cross the 10,000 boundary on
both state layouts. The two PerpDex selectors shift the index left
nine bits. The two clearinghouse selectors multiply it by 0x510.

| Call | FDE start | Vector | Panic site |
| --- | --- | --- | --- |
| 0x556309f | 0x5aed6d0 | +0x7c0 | clearinghouses.rs 11, 29 |
| 0x55667cf | 0x5aed760 | +0x1330 | clearinghouses.rs 11, 29 |
| 0x517bb70 | 0x5aed7f0 | +0x4630 | perp_dex.rs 29, 29 |
| 0x517aa80 | 0x5aed880 | +0x3ac0 | perp_dex.rs 29, 29 |

Each matches 112 bytes raw and all 107 outside eight fields. This
replaces four previously fully placed comparisons. Across 13 existing
intervals the packet now verifies 1,299/1,665 raw-equal bytes and
1,249/1,249 bytes outside 104 RELAs. The [live audit](offline.log)
counts nine remaining placed DEX registrations in the upper closure.
No additional function starts or gate changes.
