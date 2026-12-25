# RE-005 #3912 — SideMap in the JSON RegisterSpot path

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component action-wire, dependency vendored-crates. Static comparison on
f1027c6834 plus the lane's Cancel packets. No gate or first-party credit.
This follows the by-value calls identified in the
[SpotDeploy packet](../RE-005-i3912-spot-deploy-pair/README.md).

## Evidence

ELF virtual addresses in .text, exclusive ends, file offset VA minus
0x1000. The JSON writers at 0x28c8010 and 0x28c9a60 call 0x250b860 at
0x28c82f7 and 0x28c9d47. They pass SideMap from 0x5ea8db with length 7.
The MessagePack callers 0x28c66b0 and 0x28cb4b0 pass the same name at
0x28c6a09 and 0x28cb809 but reach 0x2506f40. All four argument blocks
are retained in [census.json](census.json).

At 0x250b860 the allocation is 128 bytes for two 64-byte items. The two
calls at 0x250b8b3 and 0x250b917 read qwords at offsets 0 and 8 and pass
values in RSI. Both point to 0x25d4db0 and use the same return area at
rsp+0x60. Error tag 0x1c on either call leads to the common load at
0x250b929 with zero or one initialized item to drop. The helper supplies
Token and Unvalidated from 0x5f149e and 0x5f174d. This supports an
ordered pair of wrapped tokens. The original container type is unknown.

| Target extent | FDE | Raw | Outside RELA | Fields |
|---|---|---:|---:|---:|
| 0x250b860–0x250bace | 0x111d968 | 558/622 | 554/554 | 17 |
| 0x25d4db0–0x25d4eaa | 0x1122058 | 208/250 | 206/206 | 11 |

Only the first row is new. The second is a cross-check selected through
the first row's two call relocations. One of one selected functions
is relocation-qualified, zero raw equal, zero unmatched.

## Implementation and comparison

[driver.rs](driver.rs) serializes a fixed pair using a two-item tuple
and an iteration over both values. The by-value helper is kept separate.
A private build copy of serde 1.0.229 exposes ContentSerializer and
requests inlining of serialize_newtype_struct and tuple serialize_element.
The explicit two-call control also gives 622 bytes but agrees at only
413 of 554 fixed offsets. Both complete controls and the 856/888-byte
MessagePack negatives are retained. Two fresh builds agree on the records
and object bytes. See [offline.log](offline.log).

Only four-byte PC32, PLT32 and GOTPCREL fields with addend -4 from ELF
RELA are masked. Local and target calls, allocator slots, _Unwind_Resume
imports and literal bytes are checked independently. A low-bit flip at
every byte fails the comparison or changes the resolved destination.
Truncation and extension fail. CIE and FDE bytes are compared outside
personality displacement, CIE distance, initial PC and LSDA pointer.
For the prior helper only, the local FDE length includes four extra
trailing DW_CFA_nop bytes. The verifier checks and removes these for the
CFI comparison. The 64- and 40-byte exception tables agree.

## Reproduce

Run at repository root with Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (59807616e) and Cargo 1.95.0 in fresh directories.
[build.sh](build.sh) uses the offline RE-010-alt-action-deserializers
harness lock (SHA-256 f9a1bc644d84934a88f5525dfab519d6ab5a1072745a780bbb8b9804c8f06655),
optimization 3, overflow checks, four driver codegen units and ThinLTO.
Neither candidate nor captured executable is run.

```sh
p=research/work-items/RE-005-sidemap-content-250b860
bash "$p/build.sh" work/side150a
bash "$p/build.sh" work/side150b
python3 -B "$p/census.py" --builds work/side150a work/side150b | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -M intel --start-address=0x250b860 --stop-address=0x250bace artifacts/node/115/hl-node
```

Add `--write` to the paired check to regenerate the census and object
bodies. Run `python3 -B "$p/register.py"` and `make catalogue` on a base
missing the new extent.

## Results and limitations

The two drop destinations 0x230ca40 and 0x25f9e80 are kept distinct.
Their own relocations, tuple cleanup, allocator and personality
equivalence, global placement and runtime behavior remain open. No
vtable call was observed in these two bodies. Next check why the
MessagePack caller of the same token writer uses a different error copy
in its 702-byte extent.
