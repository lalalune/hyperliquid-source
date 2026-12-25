# RE-010 · Group selection for 92 Action variants at 0x2bdb920

Issue #3924, action-dispatch. Base 0010df541247368a9c7a766b44da5b31c066b551.
Static Linux x86-64 ELF VAs. Input artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
No captured executable ran.

## Observations

The complete .eh_frame FDE [0x2bdb920, 0x2bdba96) was previously unmatched.
The [original probe](../RE-010-node115-action-check-2bdb920/README.md)
records both incoming calls at 0x2d3d06e and 0x2d3d630. The selector
subtracts 134 from the first qword, using index 20 on borrow. Both initial
and nested dispatch use the signed relative table at 0x60a1f0. Index 52
reads the inner pointer at +32 and loops. Of the 19 block destinations,
0x2bdb961 returns an absent group set for 67 variants and 0x2bdb973
returns a present empty set for seven. Both store success tag 0x1a2.
Arms 2 and 13 compare counts at +24 and +48 with 10001, returning tag
0x158 and the header address on overflow. They share the failure block
0x2bdba09. Arm 13 branches below the limit to 0x2bdba86.

## Evidence

One newly compared FDE, zero raw-identical functions, one relocation-qualified,
zero unmatched over this one. 335/374 raw bytes and 326/326 outside fields.
[rebuilt.hex](rebuilt.hex) contains the unmodified linked Rust symbol.
[records.json](records.json) preserves the target bytes, all difference
offsets, table bytes, fields, callee hashes and source manifest.
The verifier decodes the LEA at +20 and all E8 operands from both bodies.
It checks .rela.text against named STT_FUNC symbols and the .rodata
section, then verifies all 92 .rela.rodata PC32 entries against .text.
Every destination relative to the router must equal the original probe's
block for that index. The stripped node supplies instruction forms and
resolved destinations. ELF relocation types come from the retained link.

| Field offset | Kind | Inferred role | #115 VA |
| ---: | --- | --- | --- |
| 23 | PC32 | 92-entry table | 0x60a1f0 |
| 133 | PLT32 | Order | 0x25e4260 |
| 150 | PLT32 | Liquidate | 0x262bc00 |
| 175 | PLT32 | CancelByCloid | 0x250f3d0 |
| 205 | PLT32 | BatchModify | 0x25e4030 |
| 255 | PLT32 | VaultDistribute | 0x283c800 |
| 272 | PLT32 | CreateVault | 0x283b520 |
| 289 | PLT32 | Cancel | 0x2608f40 |
| 306 | PLT32 | VaultModify | 0x283c0b0 |
| 328 | PLT32 | VaultTransfer | 0x283c800 |
| 349 | PLT32 | Seven single-asset arms | 0x25e3b00 |
| 365 | PLT32 | NetChildVaultPositions | 0x25e3c50 |

All fields are four bytes. Calls use addend -4. The table uses the
actual section-relative addend from the link. Asset-bearing callees
must reach the classifier via GOTPCREL and RELATIVE in the build
and via slot 0x64e5b38 → 0x46aac00 in #115. The four vault functions
have distinct symbols in this link. The node shares one destination
for arms 42 and 44. Each 129-byte vault body agrees outside the four
calls from the [vault packet](../RE-010-node115-dispatch-low-vault-scope/README.md).
A swap of otherwise identical vault selectors is a negative control.

## Implementation and limits

[main.rs](main.rs) adapts the MIT probe's action projection, the
[asset scopes](../RE-010-node115-dispatch-low-asset-scopes/README.md)
and the read side of the repository's L1Map. Separate Rust match arms
for absent and empty results recovered machine block order. The original
377-byte probe grouped those variants with or-patterns. An inlined
fallible check on the ordered set length, propagated with ?, produced
the remaining unsigned branch. Keeping the borrowed helper signatures
reachable avoids replacing vector arguments by pointer and count.

Opaque payloads, unobserved error variants, and context padding model
layout only. Callee identity here means a verified call edge and role.
Liquidate has two classifier calls and the map and per-set limits,
but compiles to 2408 bytes versus 1659. The ordered-set collector
compiles to 947 versus 981. No credit for callees, table data, unwind,
or handler effects. No gate change. Next compare the BTreeSet iterator
block order in 0x25e3c50.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, GNU objdump 2.42.
rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, checked
overflow, thin LTO, 16 CGUs, classifier at 256 CGUs following B19,
vendored tikv-jemallocator 0.6.0 and --emit-relocs. Two existing cfg
warnings from the allocator. [Offline log](offline.log) includes the
historical negative result and the new check.

~~~sh
p=research/work-items/RE-010-node115-dispatch-low-group-router
python3 -B "$p/verify.py" --rebuild
TMPH=$(mktemp -d)
CARGO_HOME="$TMPH" CARGO_TARGET_DIR="$PWD/work/spot-build" cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
rm -rf "$TMPH"
python3 -B -m unittest -v tests.test_dispatch_low_group_router_115 tests.test_action_dispatch_check_2bdb920_probe_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

2026-12-22: the shared classifier lib (dispatch-low-asset-scopes/lib) includes RE-004 harness files, which since f67f0d4da0 call crate::spot_meta; lib.rs now includes spot_meta.rs too, so the lib builds again. The packet was regenerated with verify.py --rebuild --write: linked addresses and ThinLTO symbol hashes moved, every count of equal bytes outside relocation fields is unchanged, and raw-equal counts changed only where a relocation field now happens to share a byte with the node (offline.log).
