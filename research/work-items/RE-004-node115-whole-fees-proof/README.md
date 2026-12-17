# RE-004 #3913 · Segmented volume fold identity on Linux x86-64 #115

Static non-UI evidence against `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `b7afab26968638c5f50e58fd5f8796fe725a398a`. New MIT Rust and verifier confined to this packet.

## Proof of change

The behavioral model in `src/node115-fees/src/vlm.rs` and the
[segmented-fold trace](../RE-004-node115-vlm-accounting/segmented-fold/README.md)
established key order. Neither provided a compiled comparison for these two
FDEs. [fold.rs](fold.rs) rebuilds the control flow for both layouts. The
object bodies alone cannot distinguish them. The symbols and linked calls do.

| Candidate interval, end exclusive | Single key, three calls | Middle batch | List pointer and length | ET_REL extract |
| --- | --- | --- | --- | --- |
| 0x5ab7f60..0x5ab80cb | 0x561dba0 | 0x543e100 | +0x7c8, +0x7d0 | compact.hex |
| 0x5ab80d0..0x5ab823b | 0x56195a0 | 0x543dc50 | +0x1338, +0x1340 | extended.hex |

**Observed.** The verifier reads the indexed CIE backlinks, signed PC-relative
starts and lengths in .eh_frame. Both CFGs reach 104 decoded instructions,
including two backward branches, four E8 calls and no RIP-relative data.
The tag-four caller pair at 0x560e478 and 0x560f1f8 passes stack +0x70,
zero seed and R12, then saves RAX in RBX. Six more direct calls are checked
from their enclosing FDE starts. These are positive xrefs only.

The first call uses a key at +0x31 for byte tag 1. The body checks the full
word for 2 before either outer loop and tests its low dword for 1 before
the batch. Both loops copy 20 bytes from +24 and advance 64. The single
and batch helpers independently load the same pair of list fields in each
variant. The checker binds their whole target hashes and extents to existing
fees comparisons from [volume-folds](../RE-004-node115-volume-folds/README.md)
and [user-slice-volume](../RE-004-node115-user-slice-volume/README.md).

**Inferred.** Nested options and slice iterators model the valid descriptor.
A (seed, key) temporary preserves the seed spill alongside the address. An
initial by-value key experiment gave a different stack frame (0x58 instead
of 0x48). A nested optional leading key emitted a bit test instead of the
observed byte comparison. The explicit leading byte preserves that comparison.
Types and names are hypotheses. Maps is opaque and the external Rust symbols
describe call boundaries only. This object is for static comparison, with
no runtime linking claim.

## Test results and offline logs

From the repository root with the FDE index available, run

```sh
make doctor
make verify
p=research/work-items/RE-004-node115-whole-fees-proof
python3 "$p/verify.py" --scope > work/whole-fees-replay.log
diff -u "$p/offline.log" work/whole-fees-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Raw offline output](offline.log) includes versions, hashes, relocation names,
branch edges, xrefs and every raw mismatch. Scope counts reflect the tested
base. Omit --scope for a body-only replay after catalogue updates.
Each build uses `rustc +1.95.0 --crate-type lib -O -Crelocation-model=static -Cpanic=abort --emit=obj fold.rs -o OUT`
with `--cfg extended` for the second layout. Two builds per layout reproduce
the hex extracts and relocation lists. Each extract starts at offset zero.
Only R_X86_64_PLT32 at offsets 84, 221, 261 and 335 (four bytes each,
addend -4) differs. Raw 694/726, outside relocations 694/694, locally
resolved S+A-P 726/726. Two relocation-qualified candidates, zero raw-equal
bodies. Each sibling call substitution fails even though the masked body
would pass. Flipping the leading comparison immediate also fails in both.

## Scope and limits

At this base 230 of 270 mapped intervals have exact catalogue extents,
227 under fees and three under other components. Nineteen fees comparisons
fall outside that exact set. The overlapping 32-entry closure has seven
missing comparisons including quote 0x3c15ba0 and breakdown 0x3c16680.
These new folds address two of the 20 missing source-cited intervals,
supported independently by caller and helper bindings. They do not address
the seven. Eighteen bracket leads lack comparisons and two bracket matches
belong to other components. Adjacency cannot settle ownership.

No denominator or gate change. The 38 other mapped gaps after these
candidates, attribution outside the inventory, indirect users, transitive
helper dependencies, data and whole-ELF linkage remain open. No captured
execution or fresh rebuild of the four helpers. No shared registry edits.
