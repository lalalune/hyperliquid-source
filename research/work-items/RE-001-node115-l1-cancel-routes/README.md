# RE-001 #3929 · Two orderbook cancellation routes across an ownership boundary

Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `99ca2fd2521cdbeeffff3d349a47e718039ef603`. ELF VAs,
ends exclusive. Two first-party orderbook comparisons. No gate change.

## Evidence

The [eight-component census](../RE-001-node115-l1-tracker-drop/)
has only one repeated shape spanning a pending member and a
reachable unassigned function. [routes.py](routes.py) checks the
complete incoming sets. Both functions have orderbook callers and
each selects its own pair of registered orderbook extensions. Neither
has a non-GOT RELATIVE slot or mapped panic Location. Their common
search body is 0x24c55a0. The two 112-byte and 96-byte row collectors
filter on +8 and +24 respectively, including the ID. Both append to
one vector before any finish call.

| Route | Caller sites | Complete FDE | Collectors | Finish | Removal |
|---|---|---|---|---|---|
| Spot | 0x22f227d, 0x2c551c3 | 0x2d34a60..0x2d34fba | 0x233ca60, 0x233c630 | 0x2d32af0 | 0x2d2d020 |
| Perpetual | 0x22f213b | 0x2d34fc0..0x2d3551a | 0x233c7d0, 0x233c2d0 | 0x2d32de0 | 0x2d2c6e0 |

The [prior collection analysis](../RE-001-node115-post-broadcast-targets/)
and [filter comparison](../RE-006-filter-pair-233c630/) describe the
two selection paths. The market interpretations here rely on the
calls from each finish. The first selects [spot conversions](../RE-004-node115-spot-twap-compiled/)
0x2a81550 and 0x2a80cb0. The second selects [perpetual conversions](../RE-004-node115-perp-twap-trigger/)
0x2a81a70 and 0x2a81140. Calls to the two removal functions are
at +0x48 and +0x4d. Their 2,361-byte extents are already allocated
to assets. Both finishes remain unassigned and reachable from
multiple components.

## Implementation and comparison

[cancel.py](cancel.py) adapts the independent MIT
[per-user Rust](../RE-006-i3915-twap-user-cancel/user.rs) in temporary
directories. The earlier packet explicitly excluded both targets.
Two nominal market layouts replace raw arrays with named filter fields
and compile-time stride assertions. The context and finish symbols
are distinct per route. Two fresh standard-library builds per route
use rustc 1.95.0, edition 2024, rlib, opt-level 3, overflow checks,
256 codegen units, PIC, save-temps and LLVM inline threshold 250.

The two compiled roots have identical unlinked bytes. Separate
relocation records bind their respective extension pair and finish.
Each has 1,330 raw-equal bytes and 1,330/1,330 equal outside ten
four-byte PLT32 and GOTPCREL fields with addend -4. 2,740 bytes
in total, 2,660 raw equal. [bodies.bin](bodies.bin) contains both
unlinked STT_FUNC bodies. [windows.json](windows.json) includes raw
target bytes and each helper comparison. No placed-byte credit.
The verifier separately checks each signed displacement, memcmp
GLOB_DAT, release RELATIVE, unwind PLT and personality slot. Both
ring searches and both extensions per route match including their
memcmp, iterator and reserve references. The 32-byte CIE, 84-byte
FDE and 24-byte LSDA agree after resolving unwind references.

Truncating the body or fields fails. Three non-field mutations
per route fail. Ten field mutations each still pass masking but
fail binding checks. Substituting the other route's collector or
finish fails, as does transplanting its entire set of bindings.
No masks from shape grouping are used for credit.

**Remaining mismatch.** Each modeled finish is 320 bytes versus
750 and 955. The latter two have the same shapes as 0x5a18550
and 0x5a17dd0 after clearing direct branch rel32 and RIP disp32,
yet those analogues reach 779-byte removal helpers. No finish
identity, integrated context ABI, event emission, allocator behavior
or transitive closure is claimed. Next resolve the two finish calls
through their different state conversions.

## Denominator proposal

Apply [delta.tsv](delta.tsv) by start to the prior members.tsv.
Add 0x2d34a60 and replace the open 0x2d34fc0 row. [routes.log](routes.log)
shows 1,190 proposed orderbook extents, 535 raw and 649 relocation-only
comparisons, six open. Holding the other seven scopes fixed gives
8,984 disjoint members, 8,887 compared including 37 failures, 97
uncompared. These are snapshot counts. Unresolved ownership, shared
implementations and indirect paths keep identity open.

## Replay

From the repository root, Linux x86-64, Python 3.12.3, pyelftools
0.33 and Capstone 5.0.7. No execution of the target or probes.

```sh
make fde-index
p=research/work-items/RE-001-node115-l1-cancel-routes
python3 "$p/cancel.py" >work/cancel-routes.log
cmp "$p/offline.log" work/cancel-routes.log
python3 "$p/routes.py" >work/cancel-members.log
cmp "$p/routes.log" work/cancel-members.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/cancel.py" --register
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```
