# RE-012 #3927 | Profiled delay schedule snapshot 0x4fbb630 and reload 0x57d2c90

Component node-runtime. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d3234f7d7819d7d40036faeca0779479bb05edbd. This extends the MIT
[partial model](../RE-012-node115-delay-schedule-snapshot/README.md) with
a comparison of the complete snapshot, its file reload and its two cleanup edges. No gate requested.

## Reproduce

Run from the repository root with rustc 1.95.0, Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and binutils. Use five fresh directories. Only compilation and
static reads are performed. [offline.log](offline.log) records the results.

```sh
d=research/work-items/RE-012-node115-delay-schedule-4fbb630
python3 -B "$d/build.py" work/proven1
python3 -B "$d/build.py" work/proven2
python3 -B "$d/build_reload.py" work/reload
python3 -B "$d/build_reload.py" work/reload2
python3 -B "$d/census.py" --build work/proven1 --reload work/reload
python3 -B "$d/census.py" --build work/proven2 --reload work/reload2
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_node_runtime_delay_schedule_snapshot_115
python3 -B "$d/build.py" work/tailcontrol
python3 -B "$d/control.py" work/tailcontrol
objdump -d -Mintel --start-address=0x4fbb630 --stop-address=0x4fbba00 artifacts/node/115/hl-node
```

The snapshot build reuses the partial packet's locked offline model and dependencies.
The release profile uses ThinLTO, 16 CGUs, checked overflow, unwind and
opt-level 3. The driver retains a function pointer. RUSTC_BOOTSTRAP=1
enables the branch hint and -Zshare-generics=no. The probe saves post-LTO
objects. Only the binary crate gets the LLVM options in [build.py](build.py).
Use --write with the first census build to regenerate the object slice
and report. The census exports a two-window delta for tools/register_census_delta.py.

The second build uses the MIT [rate reload model](../RE-012-node115-rate-reload/README.md)
and its lockfile, release ThinLTO, checked overflow and 16 CGUs for the probe
package. [reload.rs](reload.rs) replaces the scalar multiplier with the
40-byte schedule. It retains a Rust ABI entry with track_caller and an
exported symbol so the caller location stays an argument. An earlier
pointer-only probe instead specialized that argument and gave 744 bytes
with 141 of 179 instructions aligned. The two probes are compiled separately.

## Evidence

All addresses are ELF VAs. Each row has exactly one overlapping FDE and a
complete post-LTO STT_FUNC of the same size. Direct calls at 0x4f0fd5d and
0x4f10546 enter the snapshot. Location 0x649f950 names node/src/connections.rs
at 169:45. The entry loads the flag through rdx at 0x4fbb64c before
the first clock call. The guarded reload at 0x4fbb706 targets 0x57d2c90.
The error path passes the report through slot 0x64e0b18. At 0x4fbb797
a nonzero byte at lock +0x40 selects cloning. Otherwise 0x4fbb79d tests
bit zero of the saved flag. The clear case writes 2^63+1. Both taken
branches reach 0x4fbb7ba. The two clone paths call 0x5219820 and 0x583f8e0.

The only direct E8 reference found to 0x57d2c90 in .text is the snapshot
call at 0x4fbb706. The reload is a node-runtime specialization by this
call and the paired map layout. No generic tracker ownership is inferred.
The gate at tracker +0x40 uses slots 0x64e0990 and 0x64e0008.
At 0x57d2ce0 the file timestamp request through 0x64e0a10 returns a tag
and three words. An error drops through an indirect call and returns false.
The signed date comparison at 0x57d2d19 and two unsigned comparisons
at 0x57d2d25 and 0x57d2d30 require a strictly newer timestamp.
The call at 0x57d2d51 forwards the original Location to 0x50db930.
The 2^63+1 case reports via 0x64e0b18, replaces the failure at +0x58
and leaves the old timestamp. The success path drops the old map through
the same destinations as the cleanup pair, replaces 40 bytes at +0x18,
stores the new timestamp at +0x60, clears the failure and checks the
cache at 0x64f01c0 + 24. This extends the [earlier observations](../RE-001-node115-foundation-modified-time/README.md)
with a complete compiled comparison. The JSON decoder in this probe is an
ABI stand-in. The wire format and the callee at 0x50db930 are unverified.

The .text relocations for calls at 0x4fbb99c and 0x4fbb9b1 name the model's
tuple and standalone Option drop symbols respectively. The target destinations
have separate extents. Both return for 2^63+1 and zero, jump to 0x52489e0
with rdi advanced by eight for 2^63, and otherwise shift the capacity by
four and tail-call through 0x64df4a0. Both have the same two destinations
and identical unplaced bodies. Treat these as one cleanup implementation.
No additional registry rows for either or for the downstream tree drop.

## Implementation and comparison

The previous probe produced 980 bytes and aligned 206/214 instructions.
[profiled_mutex.rs](profiled_mutex.rs) snapshots a byte before timing.
[connections.rs](connections.rs) checks the configuration first, with a
branch hint, then the low bit. Reducing the branch-fold threshold keeps
the two tests separate. A likely branch weight of 12 and disabling tail
duplication during placement reproduce register allocation and the shared
unlock block. These are reproduction parameters for this model. The original
flags, source types and source-level likelihood hints remain unknown.
The control restores default tail duplication alone. It produces 985 bytes
and aligns 210/214 instructions under the older diagnostic normalization.
That diagnostic masks branch operands and RIP displacements and earns no credit.

| Half-open extent | FDE | Raw equal | Outside relocation fields | Bound fields |
| --- | --- | ---: | ---: | ---: |
| 0x4fbb630..0x4fbba00 | 0x1313a1c | 842/976 | 832/832 | 36 |
| 0x57d2c90..0x57d2f7c | 0x1377054 | 674/748 | 656/656 | 23 |
| 0x4f30810..0x4f30849 | 0xf36cd8 | 50/57 | 49/49 | 2 |
| 0x4f2d6d0..0x4f2d709 | 0xf36814 | 50/57 | 49/49 | 2 |

[census.json](census.json) retains object bytes, hashes, raw differences,
relocations and expected destinations in order. Only four-byte PC32,
PLT32 and GOTPCREL fields are excluded from byte equality.
The addend is -4 except at reload offsets 544 and 596 where +20 addresses
the +24 field of the same symbol used at offset 574.
Each must resolve to the observed target destination. Internal branch
displacements remain compared. Each low-bit flip at each target byte
(1,838 positions) and eight length changes are rejected. The snapshot's
76-byte LSDA at 0x386a08 and the reload’s 68-byte LSDA at 0x3ce200 match.
Each CFI program matches with four extra
trailing zero bytes in the object. FDE length, CIE backlink, initial PC
and relocated LSDA pointer are separate. Cleanup FDEs match outside the
CIE backlink and PC and have no LSDA.

## Results and limitations

Two registered functions, both relocation-qualified only. The helper pair adds
two verified physical extents and no independent first-party credit.
The bound calls identify destinations. They do not prove the helpers,
allocator, formatting, file decoder, logging or unwinder equivalent.
The local probe's downstream BTreeMap destructor differs in size (779 vs
845 bytes). The captured destination has its own sysroot registration.
The key/value types and padded layouts remain hypotheses. No runtime,
whole-component denominator or ELF claim. Next trace the construction of the error niche and the
success payload at 0x50db930.
