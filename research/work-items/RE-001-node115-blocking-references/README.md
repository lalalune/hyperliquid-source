# RE-001 · Node #115 conditional blocking references

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can references in the 20 conditional blocking functions be placed from
other functions that enter the same runtime? [The prior packet](../RE-001-node115-foundation-blocking/)
identified the Rust dispatch code, checked the operands individually
and left all 563 fields masked.

## Independent callers

Four captures use the same sequence of runtime operations as the conditional
dispatchers. A save call precedes the setup and cleanup releases the buffer
during unwinding. Exclude both buffer operations when aligning the references.
Each pair has a 629-byte and a 686-byte function. They must agree on all 20
shared roles, including all repeated uses, before testing the dispatchers.
The larger capture uses four TLS references, the smaller uses one.

| Complete capture FDEs | Location for base/src/u.rs line 531 column 9 | Display | Other FDEs with the same 20 references, including captures |
| --- | --- | --- | ---: |
| 0x269ae20 and 0x269ab70 | 0x64375a8 | 0x24a7c50 | 11 |
| 0x4e35990 and 0x4e35e90 | 0x649db00 | 0x5616320 | 19 |

The [survey](comparison.json) checks RIP-relative LEAs to the three known
copies of this Location using Capstone 5.0.7 from each .text FDE start.
It excludes the 20 dispatchers. A further 1,033-byte function at `0x452aab0`
uses `0x648f2e8` and shares only 15 of the 20 destinations with either
group. The other five roles are the application site, Display, one standard
library location and the reset message and location. This is a reference
survey and gives no new function ownership or reconstruction credit.

## Comparison

[rebuild.py](rebuild.py) uses each complete compiler FUNC's own relocations.
It chooses the nearer pair within 128 KiB, then encodes both that group's
prediction and the other group's control before checking the dispatchers.
Only the scheduler setup and two calls to the same unknown operation
remain unplaced. The [placed bytes](placed.bin) retain zeros in those 60
fields. Signed four-byte displacements use destination minus next PC.
For initial-exec to local-exec TLS relaxation the register is preserved
and the immediate is -0x1130. The original verifier separately checks the
80-byte context, TLS segment, GOT slots, imports, data and helper bindings.

| Relocation | Placed |
| --- | ---: |
| PC32 | 240 |
| PLT32 | 60 |
| GOTPCREL | 180 |
| GOTTPOFF | 23 |

Across 20 original FDEs, 8,545 of 10,738 bytes matched before placement
and 10,535 after it. No new ranges or exact matches. The [comparison](comparison.json)
keeps all 20 failed swaps, including raw bytes and differing offsets.
Each swap changes six operands. Each individual +8 displacement also fails.
[Tests](../../../tests/test_blocking_references_115.py) reverse every placement
and recover the archived compiler bytes. The [prior registrations](previous.json)
preserve the original evidence. The mode type, exact captures, recursive
callee equivalence, unwind sections and full Foundation identity remain open.

## Offline replay

The old verifier's whole-report check now fails. Of the 43 original additions,
21 dependencies already appear in the registry under later evidence. After
indexing all 55 functions by start, the only differences are these 21 prior
IDs, checked against the pinned registry. Both fresh builds reproduced all
20,406 compiler bytes and the original relocation records. The two codegen
unit settings remain separate. See [offline.log](offline.log) for the
initial failure and results. No captured binary ran.

```bash
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
old=research/work-items/RE-001-node115-foundation-blocking
p=research/work-items/RE-001-node115-blocking-references
out=work/3906-blocking-references
mkdir -p "$out"
git show 35da0344757b7a4f9f362f1b8cdeb6b7eff7ee3d:research/byte-windows.json > "$out/base.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
for rep in a b; do
    bash "$old/build.sh" "$out/$rep"
    python3 -B "$p/rebuild.py" "$out/$rep" "$out/base.json"
done
CARGO_TARGET_DIR="$PWD/work/3906-map-refs/cargo-tests" cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-base/Cargo.toml --test blocking
python3 -B -m pytest -q --tb=short tests/test_{blocking_references_115,foundation_closure_115,foundation_byte_matches_115,node115_catalogue,lock_scope_references_115,first_party_byte_census_115,rust_tls_runtime_census_115,l1map_dispatch_references_115}.py
unset PYTHONPATH
make doctor verify catalogue-check reproduce
```
