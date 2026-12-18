# RE-010 #3924 · LinkStakingUser request

Component `action-dispatch`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f51bdd2b332f6bc08bd89f9e40787060ab1a6fa1. Static analysis only.
Which row wins when both keys are present, and what is written on success?

## Observations and interpretation

The [membership guards](../RE-010-node115-link-membership/README.md) call
through 0x64e7f20 at 0x2c787ac, 0x5611d3c and 0x5611b8c. They pass
the links map at state +0x40a0, +0x40a0 and +0x4c10 respectively.
The dynamic relocation resolves to 0x469fa60. The full FDE ends at
0x469fe8d exclusive. [census.json](census.json) includes the three
caller witnesses, full body, unwind inputs and referenced extents.

Following [the state evidence](../RE-010-link-staking-state-115/README.md),
interpret the first 20 bytes of the pair as the staking key and the
next 20 as trading. The comparison at 0x469faa4 checks equality before
any lookup. On equality the routine returns an owned string with
tag 0x16f. The last four bytes of the 36-byte message are immediate.
The two searches use the second key first. Tree nodes have keys at +8,
count at +0xe6 and children at +0x1d0. The ring path calls 0x4559130
at 0x469fc0e and 0x469fd76, indexing 41-byte entries with values at +20.
At 0x469fc41 and 0x469fdad a nonzero value tag rejects the trading
and staking rows respectively. Thus an established trading row wins
if both are established. Absent rows and pending rows pass each check.
At 0x469fe1b the new value has tag zero and the staking key as peer.
The call at 0x469fe49 writes under the trading key. Result tag 0x1a2
indicates success. The writer itself is an external boundary.

| Message | VA | Length |
|---|---|---|
| Cannot link a staking user to itself | 0x7db3f4 | 36 |
| Trading user already has a link established | 0x7db443 | 43 |
| Staking user already has a link established | 0x7db418 | 43 |

## Comparison and controls

[core_link.rs](core_link.rs) uses two map representations, a 21-byte
tagged value and a projected result. The test implementation of the
writer handles both maps. Release builds retain the call boundary.
Two fresh builds produce equal section bytes, relocation records and
frame inputs. [bodies.bin](bodies.bin) is the complete unplaced
.text.request section. The FUNC size is 1069. The raw comparison agrees
on 998/1069 bytes and the relocation-qualified comparison on 997/997.
CIE and CFA match, with no personality or LSDA. No vtable load identified.

All 18 fields are four-byte RELA displacements. Addends are -4 plus
the literal offset, if any. Both literal sections and target slices
are checked. The replay permits compiler hashes on local references
to vary across roots, retaining the archived names and checking their
roles, addends, kinds, ordering and target addresses.

| Field offset | Kind | Target |
|---|---|---|
| 0xa5, 0x26d | GOTPCREL | memcmp GLOB_DAT 0x64dfb50 |
| 0x15c, 0x1ee, 0x35a | GOTPCREL | 0x64df480 → 0x6355830 |
| 0x16c, 0x177 | PC32 | self message +16, +0 |
| 0x1af, 0x317 | PLT32 | 0x4559130, 571-byte search |
| 0x1fe, 0x209, 0x214 | PC32 | trading message +27, +16, +0 |
| 0x36f, 0x37a, 0x385 | PC32 | staking message +27, +16, +0 |
| 0x3ea | PLT32 | 0x3ce1080, 1325-byte writer |
| 0x419, 0x429 | GOTPCREL | 0x64df498 → 0x141e264 |

Reversing the initial equality operands leaves eight unexplained bytes
at offsets 43–46 and 48–51. The verifier also rejects a bit flip in
each target byte, each message byte and the CFA, 1192 cases total.
Two Rust tests cover sizes and all 16 combinations of absent, pending
and both established tags on each map, including equality, a last-byte
difference, rejection without mutation and pending replacement.

## Reproduce

From repository root on Linux x86-64 with locked dependencies cached.
[census.py](census.py) builds ad_val_ref offline for the allocator rlib,
then uses rustc 1.95.0, edition 2021, -O, overflow checks, 16 CGUs,
ThinLTO, saved objects and --emit=obj. Use --write for archive generation.
[offline.log](offline.log) records versions and raw metrics. Only the
synthetic tests execute.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-link-request
mkdir -p work/i30
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
rustc +1.95.0 --edition 2021 --test "$p/core_link.rs" -o work/i30/request-tests
work/i30/request-tests
python3 -B -m unittest tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

## Gaps

No credit here for callers, helper implementations, allocator, data,
linked placement or finalize at 0x469fe90. The original source types,
compiler settings and full component identity remain open.
