# RE-002 · Serde dispatch references

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Do the existing public Serde probes predict the remaining operands of the
[initial](../RE-002-node115-serde-monomorph-census/),
[second](../RE-002-node115-serde-monomorph-wave2-census/) and
[third](../RE-002-node115-serde-monomorph-wave3-census/) censuses?

Two offline builds reproduced 599 source sections in seven object files.
All are still partial. Over 393,492 bytes, the unmasked match count rises
from 345,395 to 367,715. The remaining 25,777 unequal positions are inside
6,995 compiler relocations. The [comparison](linked-comparison.json) reports
the original, linked and target hashes, the placements and the residual
fields separately. The [candidate bytes](linked-code.bin) leave the latter
unchanged. The original census entries remain under `prior_candidate`.
This changes no coverage extent, component gate or first-party count.

## How the operands were predicted

[Source evidence](predictions.json) includes the compiler objects, named
bindings, all candidate lists, relative table cells and the failed direct
call trial. Derive the plan before checking each caller's displacements.

| Evidence | Placed fields |
| --- | ---: |
| Imported functions and independently verified slots | 2,386 |
| 249 switch tables, 5,790 cells | 472 |
| Content cleanup | 2,225 |
| Invalid type and unexpected value | 368 |
| MessagePack error construction | 500 |
| Vector iterator cleanup | 384 |
| JSON invalid type lookahead | 122 |

* Recompute the [allocator, system and unwind bindings](../RE-002-node115-thinlto-external-slots-link/).
  For addition overflow, replay 60 references from completed functions
  in the separate standard/vendor census. Check seven complete
  [MessagePack methods](../RE-002-node115-rmp-primitive-link/) to identify
  the formatter slot for both hashes of the same public Display method.
  Each slot must be a real dynamic GOT entry. The evidence includes a
  binding for a string conversion even when no measured operand uses it.
* For each post-LTO switch, require every PC-relative cell to refer to
  that caller's text section. Enumerate positions in read-only data by
  the first arm. Require exactly one full table reproducing every cell and
  check that every subtable destination lies within the caller FDE.
  The address four bytes later must fail. The tables receive no code credit.
* Match helpers by their full length and all non-relocation bytes, excluding
  every measured caller. Only the named families in the replay participate.
  For repeated helpers the nearest matching body is a locality hypothesis.
  For the Content destructor first locate the closest independent Content
  error helper and then the matching destructor closest to it. All 32
  destructor candidates are retained. A direct nearest search from the
  caller failed at 384 uses.
* The unresolved calls include visitor specializations and ambiguous
  helper or data references. Selecting a sole matching external helper
  by instruction shape alone fails 37 times in 41 trials. None of these
  trials authorizes a placement. Retain the observed destinations only
  in the negative evidence. Shifting each accepted address by eight fails,
  as do all 73,993 other helper choices and a bit change in each caller.

These are placement checks against an observed artifact. They do not
identify private types, prove unique build flags, establish the identities
of helper internals or reproduce whole linked objects. All earlier Rust
and crate licenses continue to apply.

## Offline replay

Use Python 3.14, GCC, Rust 1.95.0 and the existing locked crate cache from
the repository root. Both Wave 2 e0 inputs are identical. Build that
manifest once for the two sets of records. The log records both builds
with different ordering. No captured executable or generated probe runs.

```bash
set -e
p=research/work-items/RE-002-node115-serde-dispatch-references
tmp=$(mktemp -d)
git show 866d6e3f4e11a4200553cf39e245a16884b6c742:research/byte-windows.json >"$tmp/base.json"
root=research/work-items/RE-002-node115-serde-monomorph
diff -r "$root-wave2-census/w2_e0" "$root-wave3-census/harness_w2_e0"
export CARGO_TARGET_DIR="$tmp/obj" RUSTFLAGS='-C save-temps'
for input in "$root-census/harness" "$root-wave2-census"/w2_e{0,1,2} \
             "$root-wave3-census"/harness_{main,aliases}; do
    cargo +1.95.0 build -j2 --release --offline --locked \
        --target x86_64-unknown-linux-gnu --manifest-path "$input/Cargo.toml"
done
python3 -B "$p/rebuild.py" --registry "$tmp/base.json" \
    --objects "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q tests/test_serde_dispatch_references_115.py
```

[Offline results](offline.log) include the two replay hashes and controls.
