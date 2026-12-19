# RE-001 #3929 · Hyperliquidity band at 0x38bcaa0 and seven inventories

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5b75fa47b95c32c2886c75532a326a384631fcd3`. ELF virtual addresses,
exclusive ends. Static reads only. The test runs independently authored Rust.

## Evidence

The sole observed caller, 0x38bc000..0x38bca91, passes the two bounds in
RDI and RSI at 0x38bc87e with RDX inherited from 0x434f660. Its direct
call at 0x38bc886 tests AL and branches to 0x38bc7c6 on success.
The caller's Location at 0x646e4c8 points to l1/src/hyperliquidity.rs
360:29. The [previous probe](../RE-010-node115-market-cap-band/README.md)
inferred the inclusive cap check and obtained 188 bytes from Rust. It
needed an IR change to reproduce the 212-byte extent. This probe builds
[a wrapper](band.rs) around [market_cap_in_band_with_force](../../../src/l1-shared/src/hyperliquidity.rs)
and the existing [argument cache](../../../src/node115-base/src/build_mode.rs)
as separate crates. Only the cache uses LLVM likely-branch-weight=500.
The build uses unmodified rustc output. This weight demonstrates one
way to get the observed layout. The original profile is unknown.

At 0x38bcaa0..0x38bcb74 the two products saturate at the first multiply
by 700000 and 1300000 respectively. Overflow at either following multiply
by 100 returns false before touching the cache. Otherwise the cache is
forced for both outcomes. The range test includes both endpoints.
The Rust test uses wider arithmetic at endpoint neighbors, zero and both
kinds of overflow. Machine instruction order is material. Reversing the
first comparison to lower <= cap changes offsets 70 and 72. Removing
the weight override produces only 188 bytes in total.

## Implementation and comparison

[Records](records.json) store raw code, source relocations, exact differing
offsets, controls, caller bytes, and both FDEs. Two builds reproduce the
same compiler objects. The CIE matches and the FDE programs match after
accounting for a four-byte padding difference. Neither has an LSDA.
188/212 bytes agree before placement, including all 188 outside five PC32
and one GOTPCREL fields. A one-bit change in any of those 24 field bytes
survives masking. All 212 single-byte mutations fail placed equality,
as do a shifted start and a truncated end.

[Replay](band_check.py) recovers four symbol addresses using all ten fields
of the separate 107-byte getter at 0x1560a40. Each getter field supplies
S = destination − 4 − addend. Repeated symbols must agree. The probe
uses S + addend − field VA in the band object, with no band operand
read for prediction. Offsets 84 and 120 select the state at 0x64f01d8,
101 the cell at 0x64f01c0, 127 the vtable at 0x63fe250, 134 the
once.rs Location at 0x63fe278 and 152 the slot 0x64df9f0 for 0x5c87d50.
The [placed body](placed.bin) then matches 212/212 with no masks.
The registered raw result represents peer-based placement, with no
independent final node link.

The cell, table, Location and path match in the object with four pointer
bindings checked separately. Both 78-byte callbacks at 0x1568980 and
0x155fd80 qualify outside their three operands. Table order distinguishes
the two identical bodies. No extra windows are claimed. The initializer at
0x1568de0 still differs (2598 vs 2364 bytes). The shared Once runtime,
panic helpers, caller and whole-ELF layout remain outside this comparison.

## Provisional component inventories

[Inventory](inventory.json) updates the [prior delta](../RE-001-node115-evm-pool-submit/delta.json)
by start. Apply its four upserts after that delta to the [base list](../RE-001-node115-evm-pool-replace/members.tsv).
0x38d3490 changes from EVM to l1-shared. DEX adds 0x5360b00 and EVM adds
0x5b640d0. Only 0x38bcaa0 changes here from open to placed.
[Replay](inventory.py) regenerates members.tsv, xrefs.tsv and paths.tsv
in work/l1-market-band, with their complete hashes in the inventory.
It joins catalogue comparisons and prior ownership proposals to actual
FDE extents, reruns the [graph](../RE-001-node115-seven-component-closure/README.md)
including direct calls, GOT and relocated data, and records location and
string evidence and caller samples per start. Each physical extent counts
once. 53 have raw peers. The raw column includes existing placements.

| Component | Proposed | Raw | Relocation only | Miss | Uncompared | Reachable unassigned |
|---|---:|---:|---:|---:|---:|---:|
| bridge | 347 | 144 | 191 | 0 | 12 | 72 |
| evm | 596 | 170 | 379 | 0 | 47 | 448 |
| staking | 749 | 329 | 402 | 6 | 12 | 83 |
| dex-registry | 646 | 182 | 461 | 0 | 3 | 299 |
| l1-shared | 583 | 48 | 489 | 0 | 46 | 841 |
| info-api | 551 | 99 | 452 | 0 | 0 | 257 |
| evm-rpc | 170 | 10 | 146 | 0 | 14 | 436 |
| Union | 3642 | 982 | 2520 | 6 | 134 | 2126 |

Traversing through registered dependencies exposes 2126 distinct additional
unassigned starts. Components can reach the same start. Paths marked
direct need no intervening registered dependency and may cross data edges.
3858 indirect sites remain. Ownership, missing extents, dynamic dispatch
and helper closure remain open. No gate or total_function_windows change.
Next check the caller's cap producer and HYPE exception.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and Rust 1.95.0 (59807616e, LLVM 22.1.2). The [build](build.sh)
uses edition 2024, opt-level 3, overflow checks, 16 CGUs and ThinLTO.
It extracts both module sources at the pinned base. No external crates.

```sh
p=research/work-items/RE-001-node115-l1-market-band
bash "$p/build.sh"
python3 -B "$p/band_check.py"
python3 -B "$p/inventory.py" --cache
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Run the inventory after the scan finishes. For initial generation the
comparison used --write --register with the fp-l1-shared shard and the
inventory used --write. Registration uses vaults_registry_i3925.upsert_windows.
