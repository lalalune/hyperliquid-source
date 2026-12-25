# RE-009 #3923 · Rayon bridge at 0x5b37320

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3e98495f63. The [earlier dispatch comparison](../RE-009-i3910-b-root-dispatch/README.md)
left this bridge unregistered because both diagnostic file paths differed.
Can the same locked source reproduce both complete panic locations?
One vendored-crates comparison allocated to abci using the
[strict reachability row](../RE-009-node115-abci-hash-reachability/reach.tsv)
and [inventory lead](../RE-009-node115-abci-inventory-v2/inventory.tsv).
No new callback, helper, data, first-party or gate credit.

## Observations

At ELF VA 0x54435b2 the caller sets the group count to 59 and calls
0x57c3b30. Its direct call operand at +125 selects the complete FDE
[0x5b37320,0x5b375eb). The bridge zips a mutable slice producer with
an owned array producer. They advance by 24 and 16 bytes. The two
split failure blocks reference the same nine bytes at 0x93ebae and
different Location records. The indirect method offsets remain
ordinary code bytes. The 59 input descriptors are compared to the
prior target inventory and remain external to this generic build.

| Bridge operand | Target | Rayon 1.10.0 suffix | Line | Column | Full file bytes |
|---|---|---|---:|---:|---:|
| +675 | 0x64bcc08 | src/slice/mod.rs | 984 | 40 | 60 |
| +700 | 0x64bcbd8 | src/vec.rs | 221 | 35 | 54 |

## Implementation and comparison

[build.sh](build.sh) reuses the [locked probe](../RE-009-i3910-b-root-dispatch/Cargo.toml)
and [generic implementation](../../../src/node115-db/checkpoint-hash/dispatch.rs).
The vendor-specific remap follows the #115 source prefix already observed
in [Rayon](../RE-002-node115-rayon-link/rebuild.py). This is a build
parameter hypothesis. The compiler receives source and directory mappings
only. The verifier reads the two complete file strings through the
respective image relocations and compares the bytes and coordinates.
The [records](census.json) retain the earlier mismatching hashes.

Two separate offline builds give ELF SHA-256
`be6d5b8bd6e77205df9b72ff12ed83db559310fb7099e63108b88bc30f001904`.
The [linked bridge](bodies.bin) has 686/715 raw bytes equal and
679/679 equal outside nine four-byte fields. The linked STT_FUNC,
source FDE and target FDE have equal lengths. CIE and CFA agree,
with no LSDA. The only FDE hit is 0x5b37320. The two PLT32 fields
at 324 and 632, three GOTPCREL fields at 360, 686 and 711 and four
PC32 fields at 668, 675, 693 and 700 all have addend -4. The verifier
checks every source symbol, decoded operand, target binding, panic
path and shared message. Applying the measured displacements in a
scratch copy recovers all bytes. Each single-bit change at 715 byte
positions fails placement. Redirecting either panic site to the
other location passes masking but fails both path and placement checks.

The callback remains the existing storage comparison. The worker
accessor, in_worker, global registry and panic_fmt agree outside their
own fields. The two worker TLS references agree within each image,
but the source offset is -72 and the target offset is -1160.
Worker TLS placement, transitive relocations, visitor behavior and
whole-ELF identity remain open. Next compare the 59-slot caller itself
at 0x54423c0, including its repeated descriptors.

## Reproduce

Repository root, Linux x86-64, Python 3.12, pyelftools 0.33, rustc
1.95.0, gcc-13 13.3.0, ThinLTO, opt-level 3, overflow checks, harness
15 CGUs, four build jobs. [Output](offline.log). Upstream static-mut
and unused-code warnings occur during builds. Neither image is run.

```sh
d=research/work-items/RE-009-abci-zip-bridge
for out in work/br148a work/br148b; do
  taskset -c 0-3 bash "$d/build.sh" "$out"
  python3 -Bu "$d/verify.py" "$out/release/storage-parallel" >"$out/result.log"
  cmp "$d/offline.log" "$out/result.log"
done
cmp work/br148a/release/storage-parallel work/br148b/release/storage-parallel
python3 -B -m unittest tests.test_storage_b_root_dispatch_115 tests.test_register_census_delta
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5b37320 --stop-address=0x5b375eb artifacts/node/115/hl-node
```

Use --write to regenerate the saved records. The window is registered in `research/byte-windows/abci-keys-rows-clones.json`.
