# RE-002 · First nonempty TCP compression row

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [780-byte collector](../RE-002-node115-tokio-lz4-collector-link/README.md)
calls `0x4782260` through its field at +33. The collector probe
emitted a 405-byte iterator helper. Its [negative result](../RE-002-node115-tokio-lz4-collector-link/iterator-negative.bin)
is checked and retained. The new [probe](probe.rs) places
`find_map` in a generic function taking a mutable iterator. This
produces the complete 406-byte Map::try_fold STT_FUNC, matching the
FDE at `0x4782260..0x47823f6`.

The iterator visits 40-byte map buckets and clears three atomic
counters by exchange. It includes each visited row in the
saturating totals and stops when a nonempty record is found.
The zero interval and invalid key niche both continue the scan.
For a nonempty record it divides encoded bytes by raw bytes.
A search that exhausts the map sets the tag at +6 to two.
The probe reproduces the observed helper in isolation. Its
generic interface and use of Relaxed ordering are hypotheses.
The exact original expression and complete build graph remain
unknown. The collector and iterator were reproduced by separate
compilations.

[Replay](rebuild.py) reads the call field in the disjoint
collector to locate the measured body. It resolves both
R_X86_64_PC32 fields using the two unique 16-byte constants
from the compiler object. It compares all 406 bytes only after
linking. ET_REL equality is 398 bytes. The remaining eight
bytes match after placement, with no masking or reuse of
target operands. The [verifier](verify.py) independently checks
the full FDE, caller and decoded instructions. For the 66-prefixed
movapd it checks the opcode and complete four-byte displacement
because Capstone 5.0.7 reports width two. Both shifted placements,
both swapped constants and 406 one-bit corruptions fail.

## Offline replay

Run at the repository root with Rust 1.95.0, Python 3.14,
GNU readelf, pyelftools 0.33 and Capstone 5.0.7.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-lz4-first-row-link
base=ff53c67b6ab5d5aa795b390ecdc403e94ff112d2
for rep in a b; do
    d=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$d/windows.json"
    cp "$p/probe.rs" "$d/probe.rs"
    rustc +1.95.0 --edition=2024 --crate-name drain --crate-type lib \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=8 \
        --emit=obj --out-dir "$d" "$d/probe.rs"
    rustc +1.95.0 --edition=2024 --test -Copt-level=3 -Coverflow-checks=yes \
        -o "$d/check" "$d/probe.rs"
    "$d/check" --test-threads=1
    python3 -B "$p/rebuild.py" --registry "$d/windows.json" --target-dir "$d"
done
python3 -B "$p/verify.py" --registry "$d/windows.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change type is non-UI. The [comparison](linked-comparison.json)
and [offline log](offline.log) retain both builds, placements and
negative hashes. Synthetic tests check saturation, empty scans,
early return and untouched later buckets. Only the synthetic
tests ran. No captured executable or network operation was used.
