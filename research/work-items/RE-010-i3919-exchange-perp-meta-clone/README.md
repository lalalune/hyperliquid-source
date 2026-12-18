# RE-010 #3919 | What does the exchange clone at 0x2be0843 and 0x2c3019e?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9037a213cd. MIT probe, static only. Addresses are original ELF VAs
and the upper bounds are exclusive. No gate requested.

## Evidence

The two direct calls into 0x2cd3b70 are in exchange begin-block
0x2bdf8f0..0x2beafa1 and [trading](../RE-001-node115-loc-edge-2c3137a/README.md)
0x2c300a0..0x2c3190e. At 0x2be0830 the source stride is 0x510.
The copy starts with a vector via 0x23225a0. Its 32-byte elements have
a byte at +29 read before a string copy, then a dword at +24 and a byte at
+28. The parent reads +80, tests the capacity niche at +48 and selects
0x24ef570 for a deque. For the tree case, a zero count at +72 skips
recursion, a missing root at +56 with nonzero count reaches unwrap failure,
and a live root and height at +56 and +64 go to 0x2469120. The parent
then reads +88 and clones the string at +24, using pointer 1 for length zero.

The tree's internal allocation is 0x358 bytes, with the first child at
+0x2f8. Eleven 64-byte values precede the parent link at +0x2c0.
0x2469205 loads a four-byte key from +0x2c8. The value has a string,
a second hybrid map at +24 and an eight-byte field at +56. Both leaf and
internal code call the same nested tree and deque clones. The leftmost child
and subsequent children use the same recursive definition at offsets 60
and 577 (operand offsets). census.json retains raw code, callers, locations,
direct dependencies and frames. The E8/E9 scan covers .text and can include
embedded data. Indirect callers remain unknown.

## Interpretation and allocation

These layouts and clone order agree with the [PerpMeta and PerpAssetInfo
writers](../RE-004-node115-perp-asset-writers/README.md), including the
universe, PDI, margin table ID map, collateral token and token name.
The [margin table writer](../RE-007-i3916-risk-table-writer-cfg/README.md)
also calls the inner tree helper. The owner of the derived clone is inferred
as assets, consistent with those metadata writers. The recursive helper
is rust-alloc charged to assets. The two exchange callers remain open.
Field names, validity constraints, tier words and wrappers in perp.rs
are layout hypotheses. The tier uses three word slots and one byte as
in the [owned tiers investigation](../RE-007-i3916-risk-rebuild-owned-tiers/README.md).
The vector wrapper exposes the valid slice byte bound from the earlier
[vote probe](../RE-010-i3919-exchange-vote-outcomes/README.md).
Removing the name wrapper gave 391 bytes with 53 differences outside
relocations in exploration. The final wrapper reproduces the store order.

## Reproduce

From the repository root on Linux with Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (59807616e, LLVM 22.1.2) and cached locked dependencies.

```sh
p=research/work-items/RE-010-i3919-exchange-perp-meta-clone
out=$(mktemp -d work/perp-meta.XXXXXXXX)
bash "$p/build.sh" "$out/a"
bash "$p/build.sh" "$out/b"
python3 -B "$p/census.py" "$out/a" "$out/b" > "$out/run.log"
cmp "$out/run.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

build.sh uses the locked allocator build of RE-001-i3912-outcome-deploy-clone.
It compiles six units with ThinLTO, optimization 3 and overflow checks.
No probe or capture is executed. The verifier uses the object and frame
reader in RE-010-i3919-exchange-scan-map. The two builds agree on all
selected definitions, operand names, data and exception records.

## Implementation and comparison

| Full FDE | Bytes | Raw equal | Outside relocation fields | Placed |
| --- | ---: | ---: | ---: | ---: |
| 0x2cd3b70..0x2cd3cf7 | 391 | 343 | 343/343 | 391 |
| 0x2469120..0x2469909 | 2025 | 1840 | 1837/1837 | 2025 |

bodies.bin holds original compiler sections. bindings.json pins the 12
and 47 four-byte R_X86_64_PC32, PLT32 or GOTPCREL operands by offset,
kind, full object symbol and observed destination. Each zero field is
placed as destination minus four minus the operand VA. These destinations
are observations, so this tests compatibility at those placements.
Every one-byte low-bit flip, changed symbol, changed addend and both
one-byte extent changes fail. The verifier also checks allocator and panic
slots, memcpy and memmove imports, assertion text, Location records with
file bytes, and placed CIE, FDE and LSDA bytes. Six same-build deque
and cleanup controls in offline.log receive no credit. Searching all
same-size FDEs outside the operand fields also finds 0x564cf40 and
0x520e5f0 respectively. Neither twin is registered here.

## Results and limitations

Three direct helper builds differ in length. The universe clone is 371
versus 360 at 0x23225a0, the inner tree 982 versus 1037 at 0x2466d20,
and the inner deque 1375 versus 1069 at 0x24ebd00. The full mismatches
remain in census.json. The next question is why the universe loop compares
the byte cursor twice in the build where the target retains an independent
element count. The residual direct callees, PLT implementation, final
link layout, surrounding data, indirect dispatch and component denominator
remain unresolved. No vtable operand was identified in the two bodies.
