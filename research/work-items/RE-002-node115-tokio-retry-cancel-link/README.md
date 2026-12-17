# RE-002 · Tokio listener retry cancellation

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The previous RE-012 listener cancellation at `0x2ab0370..0x2ab0494`
gave 287 bytes for a complete 292-byte FDE. The shorter specialization
matches the separate copy at `0x2c96930` after placement. This
packet checks both those results and retains the shorter candidate's
original path, offset, extent and SHA-256.

## Source and compiler result

The smallest successful driver change was one additional
`black_box(drop_in_place::<Option<String>> as *const ())` in a
temporary copy of the existing listen-bind driver. It keeps that
drop operation reachable alongside the existing IO error drop.
The production listener, retry and allocator sources are unchanged.
Two independent Cargo targets compiled the 292-byte STT_FUNC
using Rust 1.95.0, ThinLTO, overflow checks, 8 driver and 24
net-utils codegen units.

In the original unlinked body at +258 a test and signed branch
check the capacity in five bytes. In the new compiler output a
copy and negation followed by overflow and carry tests distinguish
the absent sentinel from zero in ten bytes. The surrounding 258
and 24 bytes are identical across both unlinked sections. The
control is specific to the compiler profile. A direct object-only
trial emitted 289 bytes, and keeping the extra root there yielded
294 bytes. The source-level reason for the original graph's exact
inlining decision remains unknown.

## Placement and evidence

[Replay](rebuild.py) reads the complete ET_REL function, symbols
and ten relocations. The exact sibling at `0x2c96930` predicts
the slot order, deallocation and panic slots, and unwind target.
The exact local timer at `0x2abc7e0` independently constrains
both Arc drop slots, the panic slot and unwind destination. The
only exact std::io::Error drop between the measured FDE and
this timer is `0x2ab0780`, with the same helper label as its
sibling. The local timer replaces the other compilation unit's
`0x2ca0790` timer at both sites. No operand from the measured
function is used by the linker.

The [comparison](linked-comparison.json) records 258 equal
bytes in ET_REL form and 292 equal bytes after placement. The
complete unmasked body matches. Ten shifted fields, nine
alternative bindings and 292 one-bit corruptions fail.
[Independent checks](verify.py) also verify the changed branch
and the exact previous negative. This recovers a single code
range and leaves type identities, build provenance and full
binary equivalence open.

## Offline replay

Run in a repository checkout with the pinned comparison packets,
cached Cargo dependencies, Rust 1.95.0, Python 3.14, GNU readelf,
pyelftools 0.33 and Capstone 5.0.7.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-retry-cancel-link
source=research/work-items/RE-012-node115-listen-bind
base=ff53c67b6ab5d5aa795b390ecdc403e94ff112d2
for rep in a b; do
    d=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$d/windows.json"
    git archive "$base" src "$source" | tar -x -C "$d"
    sed -i '/black_box(drop_in_place/i\    black_box(drop_in_place::<Option<String>> as *const ());' "$d/$source/src/main.rs"
    echo "80190063526d66d99668712953ffdf93a2dc391f270824629bfb98ee7fe44e7e  $d/$source/src/main.rs" | sha256sum -c -
    CARGO_TARGET_DIR="$d/build" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
        --manifest-path "$d/$source/Cargo.toml" --bin listen-bind \
        --offline --release --locked -j2 -- -Ccodegen-units=8
    python3 -B "$p/rebuild.py" --registry "$d/windows.json" --input-root "$d" --target-dir "$d/build/release/deps"
done
python3 -B "$p/verify.py" --registry "$d/windows.json" --input-root "$d"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change type is non-UI. The [offline log](offline.log) records
both builds, comparisons, digests and corruption checks. No node
or driver was executed. No live networking was used.
