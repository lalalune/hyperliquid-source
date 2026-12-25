# RE-004 #3908 · SideMap in two SpotInfo writers

Component `assets`, Linux x86-64 node #115 only. The target is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The initial paired main was `c6a201f3d929ab621c6d81e0a853e1f9382fce58`.
The shared checkout advanced. The replay ran from `a59880b13335` through `544db51469ff`. A scoped Git diff confirmed unchanged registry and evidence inputs between those heads. See [validation.log](validation.log).
New MIT work is confined to this packet and ignored `work/i3908-pair-a/`.

Can one Rust function account for the previously unregistered call destinations
at +0xad in the two 325-byte writers? The [assets inventory](../RE-004-node115-assets-identity-inventory/)
listed both open, and the [literal check](../RE-001-i11355-w13n1-spotinfo-literals/)
left this pair unresolved. The baseline progress row already had 900 assets
windows and 859,945 bytes. The two wire conversion extent mismatches remain.
Exploratory singleton variants for 0x46aa570 gave 465 or 484 bytes versus 483.
No changes to that evidence, denominator or gates are requested. Both starts were registered on 2026-12-24 in
research/byte-windows/assets-3908-dec24.json; tests/test_assets_side_map_pair_115.py checks the rows.

## Reproduce

Run offline from the repository root on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.14.10 and Capstone 5.0.7.

```sh
p=research/work-items/RE-004-node115-i3908-pair-a
sha256sum artifacts/node/115/hl-node
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier reads the index and checks relevant registry shards one at a time.
Both starts were absent when the packet was made; a registry row for either must now name this body. It builds two objects sequentially with
`rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 research/work-items/RE-004-node115-i3908-pair-a/side.rs --crate-type=lib --emit=obj=-`.
No Cargo graph, dependencies to download or link step for the compared object.
Only the Rust tests run, using the system allocator. The object build includes
the repository's MIT [allocator model](../RE-001-foundation-entry-2dba5e0/allocator.rs).
The optional `--record` writes [body.bin](body.bin) and [records.json](records.json).
No captured binary execution. Central make checks belong to the coordinator.
Live PR counts and overlap were unavailable offline. No submission was made.

## Evidence

Change types: non-ui

Test results: Two byte-identical object builds, two Rust tests, 712 single-bit
target changes, 16 destination changes by eight bytes, a truncated body and
an incorrect RELA addend. All corruptions rejected. The tests cover modes
0 through 2, unsigned MessagePack width boundaries, extension rejection and
a same-length near miss. They exercise the model only.

Proof of change: One new 356-byte Rust STT_FUNC compares to both complete
ELF VA ranges. The verifier decodes the indexed FDE range, the instructions
and local branch targets. Each helper has 88 instructions. The allocator
has a separate tail jump at 0x635ded0 to 0x635c6d0.

| Caller instruction | Target .text range, exclusive end | FDE VA | Raw equal | Outside RELA | Placed |
|---|---|---|---:|---:|---:|
| 0x2925eed | 0x2271760..0x22718c4 | 0x10e794c | 328/356 | 324/324 | 356/356 |
| 0x3c4382d | 0x41a5600..0x41a5764 | 0x129336c | 327/356 | 324/324 | 356/356 |

Runtime logs: [Offline replay](validation.log) and [raw target bytes, frames,
xrefs, compiler relocations and hashes](records.json). The two calls encode
`e8 6e b8 94 ff` and `e8 ce 1d 56 00`. Each caller agrees with
[wave 3](../RE-004-i3908-assets-rmp-serializers-wave3/) Rust
`ser_spot_info_325` outside its ten recorded four-byte fields. RDX points
to the seven bytes `SideMap` at 0x5ea8db / 0x7db945, ECX holds 7 and R8
takes the input pointer. This is selected caller evidence.

## Implementation and comparison

[side.rs](side.rs) models a two-word newtype. Both bodies compare a ten-byte
name with `_ExtStruct`. The exceptional path returns the 21-byte error
`expected i8 and bytes`. Otherwise the byte at writer +12 selects deferred
header construction at 2 or immediate array length 2. Two calls receive
words at offsets 0 and 8. Each checks for success tag 0x8000000000000004
before continuing. The flat Rust status and tuple field order reproduce
the error and cleanup stores. The concrete writer and token types remain
inferred. The local helpers implement this bounded pair path, including
the initially empty deferred buffer. Their own code is outside the match.

| Operand offsets | ELF relocation | First destination | Second destination |
|---|---|---|---|
| 0x5a | PLT32 array length | 0x25e7940 | 0x3d50270 |
| 0xa5, 0xc3 | PLT32 tuple element | 0x2293c30 | 0x41ce7d0 |
| 0xd7 | PLT32 tuple end | 0x22997f0 | 0x41d3f60 |
| 0x101, 0x158 | GOTPCREL sdallocx | 0x64df4a0 | 0x64df4a0 |
| 0x11c | PC32 error string | 0x5f1362 | 0x7c8089 |
| 0x160 | PLT32 unwind resume | 0x63f0a50 | 0x63f0a50 |

Only these eight four-byte fields are excluded in the middle comparison.
The final comparison uses no masks. It computes signed S − 4 − P from each
object relocation and a fixed, observed VA assignment. It checks full helper
hashes against registered targets, both error slices against object data,
the RELATIVE slot to 0x635de30 and the PLT jump to the `_Unwind_Resume`
JUMP_SLOT at 0x64ee178. Layout assignments use #115 observations. No
independent link layout prediction is claimed. The parent and tuple element
also call the same array header in each group.

## Results and limitations

Two targets, zero raw-equal, two relocation-qualified, zero unmatched.
655/712 raw bytes agree and 712/712 agree with placements. This is a
serializer specialization reached from assets. No first-party byte credit
is assumed. No full helper, exception table, vtable, allocator, behavior
or ELF identity claim. The element calls lead to 0x25e9c70 and 0x3d517e0.
Next compare the second unsigned writer independently, then check the
distinct 505-byte SideMap candidate at 0x52f7640.
