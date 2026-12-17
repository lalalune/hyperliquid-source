# RE-002 · Wave 20 B stable sort wrappers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This [replay](rebuild.py) covers all 137 rust-core driftsort_main
FDEs in the [Wave 20 B census](../RE-001-node115-wave20-unattributed-b-census/).
Eleven release and 126 o2 wrappers retain their exact compiler
sections and relocation geometry. The earlier [peer packet](../RE-002-node115-collections-peer-relocations/)
provides 123 intermediate placements. Their accepted bytes, rejected
proposals and mismatch offsets are checked separately. Fourteen
wrappers retain their original unlinked sections.

## Scope of the finite selection

Both runs regenerate the [cleanup study](../RE-002-node115-driftsort-cleanup-link/)
and verify both original archives. This includes the 244 Wave 12
callers already covered [separately](../RE-002-node115-hashbrown-collections-drift-link/).
Those callers receive no credit here. The [report](linked-comparison.json)
retains the 137 earlier Wave 20 trial records and controls.

The sort candidates start with the 743 reciprocal drift and
quicksort pairs in the [first study](../RE-002-node115-driftsort-main-placement/).
Intervening helpers must fit the aligned FDE sequence and the
corresponding pointer-slot interval, with four distinct indirect
references to that slot. The ordered pool for each caller starts
with the closest such sort function within 16 MiB, then all others
in increasing address order inside the same range. No caller
operand supplies a trial destination.

The verifier binds 830 fixed references and repeats all 69,314
whole-body trials for 137 sort calls. One nearest proposal matches.
The other 136 require target selection. No strict drift helper
specialization matches. This is finite evidence of each wrapper's
complete linked bytes only. The original argument types, helper
implementations and whole-library identity remain open.

| Stage | Equal bytes out of 36,048 |
| --- | ---: |
| Original unlinked sections | 32,327 |
| Prior registry | 35,291 |
| Common references only | 35,639 |
| All fields placed | 36,048 |

Every final wrapper passes SHA-256 and complete unmasked equality.
The verifier rejects 1,104 wrong destinations and 36,048 single-bit
changes.

## Offline replay

The [log](offline.log) records two runs with separate collections
and Wave 20 target directories. Use Linux x86-64, Rust 1.95.0, GCC,
GNU objdump, Python 3.14, pyelftools 0.33 and Capstone 5.0.7.
For a fresh directory, use the following commands. No captured
binary or compiler probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-wave20-drift-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-drift.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-b-census
for profile in release o2; do
    CARGO_TARGET_DIR="$tmp/wave" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --manifest-path "$p/harness/Cargo.toml" --profile "$profile" \
        --target x86_64-unknown-linux-gnu --offline --locked
done
p=research/work-items/RE-002-node115-collections-monomorph-census
CARGO_TARGET_DIR="$tmp/collections" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/Cargo.toml" --release \
    --target x86_64-unknown-linux-gnu --offline --locked
deps="$tmp/collections/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/wave" "$deps"
```
