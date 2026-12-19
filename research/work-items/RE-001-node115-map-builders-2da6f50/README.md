# RE-001 #3906 · Four SmallMap constructors reached by twenty readers

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 01977902f981362759d6b808a9be646dd01fbff2. Can the same
constructor account for the fee, cap, oracle and nested precompile
paths, including the two distinct 56-byte rows?

## Observations

These are ELF virtual addresses with exclusive ends. Each range comes
from the actual .eh_frame record and a matching post-ThinLTO STT_FUNC.
[offline.log](offline.log) lists the call bytes and source and target
hashes. [census.json](census.json) retains the operands and comparisons.

| Range | FDE | Inferred value | Row bytes | Raw | Outside fields |
|---|---|---|---:|---:|---:|
| 0x2d9ef20..0x2d9f0cb | 0x11a1164 | HIP-3 deployer fee | 56 | 381/427 | 379/379 |
| 0x2da51c0..0x2da536a | 0x11a20e8 | Optional units | 40 | 384/426 | 382/382 |
| 0x2da6f50..0x2da7111 | 0x11a2598 | Oracle config change | 56 | 407/449 | 405/405 |
| 0x2dabca0..0x2dabe77 | 0x11a3178 | Precompile result | 88 | 417/471 | 415/415 |

[maps.py](maps.py) follows both enum readers at 0x286e6e0 and
0x286ee50 to name table 0x643ef28. It resolves signed jump table
entries at 0x5f8e68 and 0x5f8eb4 and checks the calls below.

| Index and name | Arm → wrapper → decoder | Map and sequence visitors |
|---|---|---|
| 7 setOpenInterestCaps | 0x286e9c3 → 0x2128040 → 0x1fdc660 | 0x27a6ca0, 0x2804f80 |
| 7 setOpenInterestCaps | 0x286f199 → 0x21225c0 → 0x1fddfc0 | 0x27ad7d0, 0x27d62f0 |
| 13 setDeployerFees | 0x286ead3 → 0x2126ee0 → 0x1fbce70 | 0x2792220, 0x2815930 |
| 13 setDeployerFees | 0x286f2c8 → 0x2124690 → 0x1fd7780 | 0x27b9380, 0x27e7450 |

The cap value path 0x200cae0 stores zero for tags 16 and 18, and
increments the result tag from the u64 reader 0x1fefdf0 for present
values. Fee readers 0x211a450 and 0x20e8de0 both reference descriptor
0x642b698 for the two-field UnvalidatedHip3DeployerFee. The scale and
growthMode strings are at 0x5e66b5 and 0x5e66ba. The String and bool
model follows [the deployment probe](../RE-002-node115-deps-wave-requests/src/perp.rs).
Both builders use bcmp on equal-length keys and call different row
drops. At 0x2326380 two buffers are released per 56-byte row when
nonempty. At 0x2328620 only the key needs release per 40-byte row.

Nine callers reach the scalar oracle builder, including the
[three sequence arms](../RE-001-node115-oracle-scalars-27f9290/).
0x1dc9cd0 reads the key at 0x2831210 and the change at 0x1ecafc0.
The constructor compares adjacent key bytes 56 apart at 0x2da6f9c.
On duplicate it skips nonpositive capacities at 0x2da6fe0. This
distinguishes the optional buffer from both fee buffers.

The [inner archive array and byte paths](../RE-001-node115-precompile-map-27fb8e0/)
and map path at 0x27b4150 share the last constructor. It compares
gas limits at 0x2dabd6c, lengths at 0x2dabd76 and equal-length input
bytes via 0x64df9f8. The success variant carries another Bytes value.
Row drop 0x2325100 calls through slot +32 at 0x2325139 and 0x2325153.
Concrete byte-buffer vtables are unresolved.

## Compiled comparison and limits

[rows.rs](src/rows.rs) instantiates the licensed wave 5 SmallMap with
the [adjacent array window implementation](../RE-001-node115-text-builders-2dacee0/build.sh),
RE-008 oracle types and the archive model. The Rust names and original
wrapper types are inferred. The four paths skip sorting below two rows,
use insertion sort through 20 and stable sort above 20. Duplicate keys
fail before the deque versus tree split at 64 versus 65.

Four codegen units in the rlib and four in the retaining ThinLTO binary
give four distinct qualified bodies and zero raw-identical bodies.
Both clean builds give 1589/1773 raw and 1581/1581 outside 48 four-byte
PLT32 or GOTPCREL fields, each with addend -4. The verifier checks
every destination, import or pointer, CIE with personality relocation,
CFI and 172 LSDA bytes. It rejects both one-byte shifts per body and
a low-bit change at every byte including displacements. No other
same-size FDE in [0x2d98000,0x2daf000) passes the respective mask.

The four-unit link inlines more tree code than #115. Ten rlib units
recover all four FromIterator helpers with the same Rust symbols.
Across the two builds 26 of 27 direct Rust helper bodies qualify.
The precompile stable sort at 0x4f406a0 has the right length (284)
but differences starting at +14. Neither helpers nor callers receive
additional credit. Next check that sort's allocation and unwind path.
Recursive call closure, complete vtables, placement, full component
denominator and whole-ELF identity remain open. No gate change.

## Reproduce

Run from the repository root on Linux x86-64 with assertions enabled.
[build.sh](build.sh) uses the locked spot-order harness for dependencies.
[check.sh](check.sh) records versions and input hashes and builds twice
in fresh directories. No captured binary or probe is executed.

```sh
p=research/work-items/RE-001-node115-map-builders-2da6f50
bash "$p/check.sh" >work/maps-replay.log
cmp "$p/offline.log" work/maps-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
for a in 200cae0 2326380 2328620 2dabca0; do
  objdump -d -Mintel --start-address=0x$a --stop-address=$((0x$a+480)) artifacts/node/115/hl-node
done
```
