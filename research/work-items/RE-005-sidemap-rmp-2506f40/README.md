# RE-005 #3912 — SideMap in the MessagePack RegisterSpot path

Component action-wire, vendored-crates dependency. Linux x86-64 node
#115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline f1027c6834 plus the lane's [SideMap packet](../RE-005-sidemap-content-250b860/README.md).
Does its MessagePack negative reproduce the target with another
partition of the same Rust driver? Static analysis only.

## Evidence

The two calls at 0x28c6a09 and 0x28cb809 in FDEs 0x28c66b0 and
0x28cb4b0 pass SideMap (0x5ea8db, length seven) and reach the full
.text FDE 0x111d2ac, VA [0x2506f40, 0x25071fe). Subtract 0x1000 for
file offsets. Two calls at 0x2506f95 and 0x2507025 pass the tokens by
value to 0x25d4db0. On tag 0x1c this writer also copies the wider
error payload and compares with 0x8000000000000004. This distinguishes
the error path from the 622-byte JSON specialization. The format
assignment follows the callers in the
[SpotDeploy packet](../RE-005-i3912-spot-deploy-pair/README.md).
The writer produces an intermediate serde Content value.

## Reproduce

From the repository root with Linux x86-64, rustc 1.95.0 (59807616e),
Cargo 1.95.0, Python 3.12.3 and pyelftools 0.33, use fresh directories.
The first build command in each iteration produces the prior four-unit
control and its locked dependencies. The second retains that private
serde build and changes only the driver codegen-unit count from four to
two, keeping optimization 3, overflow checks and ThinLTO. The RE-010
harness lock SHA-256 is f9a1bc644d84934a88f5525dfab519d6ab5a1072745a780bbb8b9804c8f06655.
No candidate or target executable is run.

```sh
p=research/work-items/RE-005-sidemap-rmp-2506f40
for d in work/side150a work/side150b; do
    bash research/work-items/RE-005-sidemap-content-250b860/build.sh "$d"
    bash "$p/build.sh" "$d"
done
python3 -B "$p/census.py" --builds work/side150a work/side150b | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -M intel --start-address=0x2506f40 --stop-address=0x25071fe artifacts/node/115/hl-node
```

Add `--write` to the paired comparison to regenerate the object body and
census. On a base missing the window run `python3 -B "$p/register.py"`
and then `make catalogue`.

## Implementation and comparison

Both builds agree on the raw body and complete census. The new extent
matches at 639/702 bytes raw and 634/634 outside 17 actual four-byte
PLT32 and GOTPCREL fields with addend -4. Both callers, both token
calls, the two distinct Content drops, tuple cleanup, GOT pointees
and the _Unwind_Resume PLT import are checked at linked addresses.
See [census.json](census.json) for every offset, raw difference and
destination. CIE and FDE bytes agree outside the personality
displacement, CIE distance, initial PC and LSDA displacement. The
64-byte exception table including padding agrees. Each low-bit flip
fails comparison or changes a resolved address. The earlier 856-byte
body, one-byte truncation and one-byte extension fail the extent check.

## Results and limitations

One of one new functions relocation-qualified, zero raw equal, zero
unmatched. The same objects reproduce the earlier JSON and token bodies,
including a single token symbol shared between the two writers. Neither
receives additional credit. See [offline.log](offline.log). The original
compiler partition, allocator and drop closure, personality equivalence,
placement and runtime results remain unproven. No vtable calls observed.
No gate change. Next test the different compact writer profiles in the
enclosing MessagePack serializers.
