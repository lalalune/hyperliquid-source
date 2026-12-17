# RE-002 · Wave 20 B cleanup layouts

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [replay](rebuild.py) checks 304 complete function bodies in the
[Wave 20 B census](../RE-001-node115-wave20-unattributed-b-census/).
They comprise 285 rust-core drop glue instances and 19 rust-alloc
Vec drop bodies. It excludes the [variant packet](../RE-002-node115-hashbrown-wave20-enums-link/)
and retains 234 [partial peer placements](../RE-002-node115-collections-peer-relocations/)
along with their rejected attempts. Seventy callers use the
original unlinked registrations.

## Source and candidate evidence

Every release section matches the original CGU bytes, digest
and full relocation geometry. The [report](linked-comparison.json)
retains both objects when a compiler member occurs twice. The five
duplicates agree in complete unlinked bytes and reference geometry.

Three previous studies are regenerated in full. The 151 relevant
[Vec](../RE-002-node115-wave20-vec-cleanup-link/), 100 [drop loop](../RE-002-node115-wave20-drop-loop-link/)
and 48 [VecDeque and Arc](../RE-002-node115-wave20-deque-cleanup-link/)
finite trials use the same selected bindings under the expanded
search. The report keeps the 12 cases where the stride pool failed.
The measured drop and loop domains have 2,633 and 3,954 screened
helpers respectively. Arc release uses 166 authenticated GOT slots.
The current trials use every member of the applicable pool, ordered
by function distance then address.

Four Arc layouts need the earlier [two-payload probe](../RE-002-node115-wave20-deque-cleanup-link/arc_pair.rs).
Each alternate section has the same bytes and relocation geometry
as its census shape. The original references alias a single payload.
All 166 same-slot attempts fail in each case. The two distinct
compiler names in the alternate source allow separate assignments
for the two payloads. Both source identities remain in the report.

## Five additional layouts

Two 235-byte Vec drops at 0x3da61b0 and 0x5bcf7d0 use separate
compiler-compatible cleanup sections. Two 219-byte callers at
0x3b5f5b0 and 0x57a77e0 need both the screened cleanup families and
a compiler-compatible second callee. All references to a given
symbol use one value within each caller.

At 0x5a50010 the probe's BTreeMap drop name describes the linkage
shape only. None of the initial 7,476 destinations fits. The
additional 11 nested cleanup candidates lie within 256 KiB of
the caller and have 96 to 512 bytes, repeated sdallocx calls,
both panic and unwind paths, and a shared direct call and tail
destination. Both direct transfers select 0x5a3dc70. Static
inspection shows nested payload cleanup and a 32-byte deallocation
stride. Its concrete payload and function identity remain open.

All candidate addresses come from separate evidence. No measured
operand supplies a trial address. The two references to other
measured callers are recorded as edges only, with the distinct
probe names preserved.

## Results

The replay checks 898,438 whole-body axis scores and verifies
each combined minimum by unmasked byte comparison and SHA-256.
Two initial proposals match. The remaining 302 need target
selection. The verifier rejects 1,831 wrong destinations and
37,997 single-bit changes across 1,411 fields. These results
apply to the caller bytes only. Original payload types, helper
implementations and whole-library identity remain open.

| Stage | Equal bytes out of 37,997 |
| --- | ---: |
| Original unlinked sections | 32,959 |
| Prior registry | 35,732 |
| Common references only | 36,633 |
| All fields placed | 37,997 |

## Offline replay

The [log](offline.log) records two runs using separate compiler
roots. Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python
3.14, pyelftools 0.33 and Capstone 5.0.7. The following commands
recreate the build without executing captured binaries or probes.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-wave20-glue-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-glue.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-b-census
CARGO_TARGET_DIR="$tmp" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/Cargo.toml" --profile release \
    --target x86_64-unknown-linux-gnu --offline --locked
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
