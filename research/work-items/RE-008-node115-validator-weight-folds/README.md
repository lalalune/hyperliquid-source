# RE-008 #3926 · How does the quorum check sum validator weights?

Consensus, Linux x86-64 hl-node #115. All addresses are original ELF VAs in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c7571fdad1. Partial static Rust comparison. No gate request.

## Observations

The [predicate packet](../RE-008-node115-saturating-stake-predicate/README.md)
establishes the flat lookup and saturation contract. The earlier
[caller reconstruction](../RE-008-node115-consensus-staking-logic-byte-matches/logic.rs)
uses a placeholder for sat_sum. Here the two sums themselves and the two
lookup helpers are compared over complete FDEs.

[Raw checks](offline.log) show the call setup in both 0x4d3e1a0..0x4d3e30d
and 0x2e112f0..0x2e11afb. At 0x4d3e217 and 0x2e117c0 the caller passes
the Location for node/src/consensus/validator_stakes.rs line 30 column 15
and calls 0x4e44c00. At 0x4d3e2df and 0x2e1188e it passes line 26
column 15 of the same file and calls 0x4e406f0. Both pairs of LEAs,
calls and Location records are checked against the ELF.

* 0x4e44c00 copies 88 bytes. The first 72 feed the key iterator.
  Three call sites at +0x48, +0x80 and +0xa5 reach 0x5138730.
  The pointer at +72 of the input selects the stakes. The tree branch
  compares 20 bytes per key, starting at node+96, reads the count
  at +318 and follows children at +320. The ring branch calls
  0x57f54e0 at +0x1a6, tests the result and bounds, wraps the index
  and selects the weight at +24 of a 32-byte row. A miss advances
  without adding. A hit adds at +0x65 and uses two carry moves.
* 0x4e406f0 dispatches on tag 2 for the two ring slices. It adds at
  +0x39 for a ring row or +0x9a for a tree value. Empty inputs return
  zero. Both paths use two carry moves. The tree descent and ascent
  have two unwrap paths. The exact navigate.rs Locations at 534:47
  and 161:36 agree in the compiled and captured records, including
  the full sysroot path. The key iterator uses the same two records.

## Reconstruction and comparison

[stake.rs](stake.rs) adapts the repository's MIT map and iterator from
the caller packet. The selected iterator uses BTreeSet keys and a fallible
map lookup. The last copied word is modelled as a reference to the
caller's validator reference. The fold never inspects its value.
The names and types are inferences. The saturation idiom follows
[history.rs](../../../src/node115-consensus/src/proposer/history.rs).
Both sums use overflowing_add and recompute with saturation on carry.
This distinguishes compiler output without proving a unique source.

| Complete FDE, exclusive end | Raw equal | Outside RELA | Placed |
|---|---:|---:|---:|
| Selected 0x4e44c00..0x4e44e03 | 499/515 | 495/495 | 515/515 |
| Total 0x4e406f0..0x4e4098d | 653/669 | 653/653 | 669/669 |
| Existing tree step 0x5138730..0x5138946 | 518/534 | 518/518 | 534/534 |
| Existing ring search 0x57f54e0..0x57f56ab | 444/459 | 439/439 | 459/459 |

Two first-party sums, zero raw-equal, two relocation-qualified, zero
unmatched in the selected configurations. The 993 helper bytes receive
no new credit. The two-unit build resolves all four direct calls of the
selected sum to the actual compiled helper symbols. advance and pair
supply extra users of the same key iterator. The other bindings check
the memcmp import, unwrap_failed slot and two panic Locations.
[Records](census.json) give the offsets into [raw object bodies](bodies.bin),
FDEs, CIEs, LSDA addresses, displacement endpoints and both hashes.

Only four-byte PC32, PLT32 and GOTPCREL fields with addend -4 are masked.
The checker independently predicts every displacement as destination
minus field VA minus four and requires full equality. It checks the CIE
except for the personality displacement, and compares FDE range,
augmentation size and CFI excluding trailing zero padding. Record links,
start displacements and LSDA pointers are excluded. The two object LSDA
sections match at the parsed target addresses. Truncation, extension and
each of 2,177 single-byte low-bit flips must fail, including relocated bytes.

## Reproduce

Run from the repository root on x86-64 Linux with rustc 1.95.0, Python
3.12.3 and pyelftools 0.33. [build.sh](build.sh) uses only the Rust
sysroot, ThinLTO, opt-level 3, overflow checks and PIE. It emits objects
twice and builds the control. No node, visor or probe is executed.

```sh
d=research/work-items/RE-008-node115-validator-weight-folds
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" > work/validator-weight-replay.log
cmp "$d/offline.log" work/validator-weight-replay.log
```

## Negative results and limits

The simpler saturating_add control still gives 515 bytes for selected
but differs outside RELA at 42 bytes. It gives 637 bytes for total.
With two units and inline threshold 160 the total is only 369 bytes.
With four units and threshold 225 the selected sum grows to 1,021 bytes.
The probe's quorum caller is 351 vs 365 bytes in both builds. The two
Location arguments disappear. The prior caller evidence stands separately.
No joint link, original CGU recovery, full unwind/personality resolution,
runtime memcmp implementation or whole component denominator is claimed.
Next test cross-unit placement of the two sums that retains the caller
Locations while keeping the tree step shared.
