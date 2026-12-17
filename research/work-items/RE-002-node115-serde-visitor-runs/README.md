# RE-002 · Serde visitor vtables in consecutive method sections

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At baseline f9d4d6987ca646d31761a29381951485093f00d3, the
[previous predictor](../RE-002-node115-serde-visitor-link/README.md)
reserved 4,810 functions globally. The records actually use 4,807 of
those endpoints. This comparison holds back 1,017 of the used endpoints
and predicts additional placements using the order of methods and
read-only tables. No method from the earlier 21,195 predictions supplies
operands or receives a new comparison. In particular the earlier 143
failures remain failures in that packet.

## Observations

The independently built serde_core 1.0.229 shapes for visit_bool and
visit_bytes yield 1,307 complete matches in 1,333 predictions. Before
placement 132,860 of those 157,751 function bytes agreed. All 157,751
agree after placement. The [prediction table](predictions.tsv) identifies
each endpoint, predicted table address, linked slice and number of unequal
positions. The [archive](linked-code.bin) retains 26 rejected candidates
with 46 incorrect bytes, all in the first displacement. Changing any
one of the five resolved operands rejects every successful prediction
in 6,535 controls. No mask or second guess is applied.

## Link hypothesis

1. Group the authenticated whole FDEs by identical method name and
   consecutive 16-byte-aligned section order. Within a run, reserve
   the first used endpoint, every eighth from there, and the final one.
   The stride was selected during exploration of this image. This is a
   within-image test of section placement.
2. Check the two endpoint bindings against the source, ELF relocations,
   expected strings, formatter, message and error constructor. A pair is
   eligible if all four shared destinations agree and its expected-value
   tables are separated by exactly 32 bytes per intervening step.
3. For each interior method, calculate its table VA by that stride.
   Check an empty drop slot, zero object size, unit alignment and a
   dynamic relocation to a formatter referencing printable expectation
   data. The five operands are then calculated from the two reserved
   endpoints and original relocation records. Only after fixing this
   schedule does the verifier compare each proposed body to the ELF.

Contiguous method sections do not guarantee contiguous vtables. The
negative results bound this inference. A successful reconstruction
does not establish the original Rust types or a unique Cargo graph.
Only complete successes enter the dependency registry. Their unplaced
sources, prior comparison and original relocations remain pinned.

## Reproduction

Use Linux x86-64, rustc and Cargo 1.95.0, GNU objdump and Python with
Capstone 5.0.7. The [previous build](../RE-002-node115-serde-visitor-link/README.md)
pins the three offline harnesses, compiler flags and upstream archive.
The same [MIT terms](SERDE-LICENSE-MIT) apply to their Serde outputs.
Run from the repository root with the locked crate cache available.

```sh
base=research/work-items/RE-002-node115-serde-visitor-link
p=research/work-items/RE-002-node115-serde-visitor-runs
python3 -B "$base/rebuild.py" --build-dir "$PWD/work/visitors-build"
python3 -B "$p/rebuild.py" --deps work/visitors-build/x86_64-unknown-linux-gnu/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The object-backed verifier checks all 768 source shapes. Omitting
`--deps` replays the pinned source archives only. The two object-backed
replays produced the same output hashes.

```text
c27ec1e15d4f5a6310190bb2429389db3f2802056b2043c00cc6c967373eac7f predictions.tsv
f3f2e8a945db58c642cadab67981f42e02d4ead3f5bff54781854cbd020c9d9f linked-code.bin
65637e4d08651a8282be7f5c8644edadf17691ed78aa356b83f210cb832bdfd6 summary.json
```
