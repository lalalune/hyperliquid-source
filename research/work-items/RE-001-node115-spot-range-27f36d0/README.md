# RE-001 #3906 · Hyperliquidity spot range readers

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 81e9c827ff. Can a Rust map with optional range values
reproduce both MessagePack sequence arms, including the signed test
in the cleanup loop?

## Evidence

[ranges.py](ranges.py) verifies the input digest, ELF virtual addresses,
decoded unwind extents, direct calls and data references. The parents
0x1a5d780 and 0x1eeb790 both reference the contiguous bytes
`spot_to_rangeensure_order_bucket_guardstruct Hyperliquidity with 2 elements`
at 0x1a5e53c and 0x1eebf29. Calls at 0x1a5da73 and 0x1a5e019 lead to
0x1923450 and the two full FDEs below.

| Access | Call | Visitor [start, end) | Tuple reader | Raw equal | Equal outside fields |
|---|---|---|---|---:|---:|
| Array | 0x1923633 | [0x27f36d0, 0x27f398f) | 0x18caef0 | 648/703 | 647/647 |
| Copied byte | 0x1923948 | [0x280c9a0, 0x280cc74) | 0x2648420 | 661/724 | 660/660 |

At 0x27f36ef and 0x280c9c8 the cap is 0x6666, the quotient of
1 MiB and 40. In the cleanup loop, the signed JLE at 0x27f38e0
or 0x280cbc0 skips a release and advances the pointer by 40 for a
nonpositive word. Otherwise a left shift by three and multiplication
by three yield 24 bytes per point. Both use the grow slot 0x64e6930
and call 0x2da7d40. The copied-byte path passes a single u8 to the
tuple rejection helper. This does not establish a successful decode.

The JSON parent calls 0x2d88950 at 0x1eebb21 and 0x1eebc5c. Its
sequence path runs through 0x2803960, 0x1de8960 and 0x22a83b0 to
0x1f88db0. The last two reference `Range`, `order_sz` and `points`.
The JSON visitor calls the same builder as the binary arms.

## Implementation and comparison

[The probe](src/lib.rs) uses the MIT wave 5 SmallMap, RE-008 Spot
and quantity types, and a transparent Serde wrapper for Option of
Range. The signed test is consistent with skipping both an absent
value and a zero-capacity vector. Exact Rust type names, the wrapper
and Point field types remain inferences. Mapping the field to the
JSON reader constrains the value more than the binary loops alone.
An exploratory unwrapped build at ten units produced lengths 721
and 742. The transparent wrapper at three codegen units reproduces
both binary arms. These compiler choices do not establish the
original crate partition.

Two clean builds reproduce [bodies.bin](bodies.bin). Neither visitor
is raw-equal. 1309/1427 bytes equal raw, 1307/1307 equal outside the
30 four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
[census.json](census.json) records raw differences, destinations,
source and target hashes, CFI and 64 LSDA bytes. In each visitor,
changing the entry, cap, signed branch or final call opcode fails
comparison. All 30 displacement changes survive masking and fail
the separate destination checks.

The tuple and map rejection helpers have identical 125-byte object
bodies and identical 32-byte table contents before linking. The call
relocation in the copied-byte visitor selects the tuple helper.
Slot +24 of the target table at 0x6435ab0 relocates to 0x26a13d0,
which expects `a tuple of size 2`. The source table's relocation
selects a matching formatter. The map alternative expects
`a map or a sequence of tuples` and fails the formatter comparison.

[Offline output](offline.log) includes the complete two tuple readers,
the inner 339-byte tuple visitor at 0x181b7d0, vector cleanup at
0x2777c60 and the 2381-byte JSON Range reader at 0x1f88db0.
These helper comparisons add no registry rows. Their downstream
calls and data have weaker checks. The JSON map visitor at 0x2803960
is 1648 vs 531 bytes and the builder is 2885 vs 462. Both full
extents and hashes are logged without an aligned score. Next isolate
JSON tuple inlining and the builder collector. Grow, other map arms,
dependent cleanup, complete vtables, CIE, link placement and ELF
identity remain open. No gate changes.

## Reproduce

From the root on Linux x86-64 with dependencies cached, run the
following. The script logs versions and uses locked, offline rustc
1.95.0 ThinLTO builds. Neither probe nor node is executed.

```sh
p=research/work-items/RE-001-node115-spot-range-27f36d0
bash "$p/check.sh" >work/spot-range.log
cmp work/spot-range.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
