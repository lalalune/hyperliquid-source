# RE-005 #3912 · Owned MessagePack finalizeEvmContract at 0x50d5ce0

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `120f0989056f10690d71bf72f5fde8537d040ba5`. All addresses are ELF VAs.
Static only. Neither the capture nor the compiled probe ran.

## Evidence

Can the writer rejected by the [reuse audit](../RE-005-node115-reuse-callee-audit/README.md)
be rebuilt with its own call targets? The audit remains correct. The writer at
`0x46d6620` calls a 532-byte string helper. Here the helper has 650 bytes.
This packet compares `[0x50d5ce0,0x50d6191)`, one complete .text FDE,
and leaves the earlier comparison and negative result intact. Main already
registers this extent as `node115-dcopy-50d5ce0` using the sibling object.
The new build reproduces its unplaced hash. The check independently predicts
all 21 destinations. Twenty VAs differ, including two copies of identical
literals. The three referent differences flagged by the registry trace to
one encoder change. Calls at +0x6a and +0x82 switch from 0x41c6610 to
0x57cf5d0. At +0x2d8 both field writers agree outside relocations, but
their calls at +0x2f repeat that same switch. Their unsigned encoders
at +0x45 are 0x3d51450 and 0x57cfd20 respectively. This observation
does not establish recursive equivalence of the remaining helper graphs. No second window or additional coverage is claimed.

The Action dispatcher FDE `[0x4d86d80,0x4d896f6)` loads the 19-byte
`finalizeEvmContract` tag from `0x9164c7` at `0x4d878b1` and calls this writer
at `0x4d878d3`. It takes the serializer from [rdx+0x40]. The vector occupies
its first three words. The flag at +0x1b selects a three-entry map (83 hex)
or three-element array (93 hex). With names enabled the payload writes
`token` and `input` after the tag. At `0x50d5e21` zero selects `create`
with a nonce, one selects `firstStorageSlot`, and the remaining valid case
selects `customStorageSlot`. No claim about invalid Rust discriminants.

## Implementation and comparison

The existing MIT [Rust payload](../../../src/node115-alt-trading-action-serialize/src/deploy.rs)
and [locked harness](../RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml)
use serde 1.0.229, rmp-serde 1.3.0 and rmp 0.8.14. Build with rustc 1.95.0,
ThinLTO, release opt-level 3 and overflow checks. Set 13 codegen units for
dependencies and override to 10 for the final harness. This split produced
a 1,201-byte STT_FUNC in two fresh target directories. The historical flags
and Rust names remain inferred. Cargo path hashes may affect partitioning.

[Object bytes](object.bin) agree at 1,135/1,201 positions and all 1,117
positions outside 18 PLT32 and three PC32 fields. [census.json](census.json)
retains the actual offsets, addends, raw differences, normalized symbol names,
compiled helper bodies, independent helper witnesses and all 16 matching
readelf CFI rows at relative PCs. Both FDEs reference the first CIE.
No indirect calls or vtables were needed in this body.

The [placement check](census.py) fills the whole measured interval with
00 and again with ff before computing any displacements. Candidate selection
was exploratory and informed by disassembly. The replay uses only other
functions for destinations. Every field has width four and addend -4.

* Use the sibling writer at `0x50d66c0` for all three literal addresses by
  exact compiler literal contents. Its writer helpers differ.
* Intersect calls in `0x50d5150` with the independently linked RE-002
  string, unsigned and reserve records. Use `0x50c7b10` for map and array
  lengths. Verify each complete linked helper against its own target FDE.
  The local harness has 532/926-byte string/unsigned writers versus 650/901
  here. The matching destination implementations come from
  [RE-002](../RE-002-node115-rmp-encode-link/README.md). The other four
  helper bodies also match the local build outside relocations.
* Among 134-byte [field writers](../RE-002-node115-rmp-serializer-link/README.md)
  calling both selected encoders, use the nearest by VA. The choice of
  `0x526eb20` is a layout inference. Both other compatible instances
  (`0x526f0c0`, `0x5271b50`) fail the raw comparison.

[Placed bytes](bodies.bin) agree at 1,201/1,201 positions, no masks.
One selected raw match, zero normalized-only or unmatched in this one-body
comparison. No additional credit for helpers or the other writer. Both fills
agree. The check rejects shortened input, flipped endpoints and a one-bit
change in each displacement. See the [offline run](offline.log).

## Reproduce

From the repository root on Linux x86-64 with the checked-in dependencies,
Python 3.12, Capstone 5 and GNU binutils 2.42, use fresh output directories.

```sh
d=research/work-items/RE-005-finalize-50d5ce0
bash "$d/build.sh" work/final-a
bash "$d/build.sh" work/final-b
python3 -B "$d/census.py" --builds work/final-a work/final-b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x50d5ce0 --stop-address=0x50d6191 artifacts/node/115/hl-node
```

Append `--write` to the two-build check to regenerate evidence.
The replay alone uses no compiler. This is a selected linked comparison.
Whole-program linkage, helper provenance in a single build, exception metadata
beyond the compared frame rules and the component denominator remain open.
Next test whether the same outside witnesses resolve other owned Action writers.
No gate change.
