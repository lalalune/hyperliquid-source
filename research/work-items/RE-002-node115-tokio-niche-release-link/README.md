# RE-002 · Tokio receiver niche layouts

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Ten complete FDEs from Tokio receiver and core destruction
routines match [2,596 bytes](linked-code.bin) with no masks.
The original sections matched 2,347 bytes. Three more FDEs
totalling 594 bytes remain unresolved. Their closest linked
candidates differ by two bytes each. They contribute nothing
to the exact count. The [report](linked-comparison.json)
retains all 21 trials, their [unlinked sections](guard-options.bin)
and [offline verification](offline.log).

## Method and limits

* The [Rust probe](probe.rs) combines the nonzero integer
  and vector layouts of the [receiver census](../RE-002-node115-tokio-mpsc-receivers-link/)
  with out-of-line cleanup and a separate [Arc owner](owner.rs).
  Nested options vary the values Rust can use to represent
  additional enum variants. The compiler preserves the frame
  layout through a transparent wrapper. The probe models the
  destructor call boundary only and is never run.
* For three- and four-word queue elements, the independent
  receivers at `0x2cddeb0` and `0x2ce0f40` each call the same
  pop twice. Two disjoint routines supply the four-word
  payload drop. For 8, 22 and 47 words, observe the paired pop
  and payload calls in the three uncredited `ArcInner` FDEs.
  Verify the pop predictions from their original compiler
  sections and check allocation size against payload width.
  The distinct release and unwind references have at least
  two witnesses outside all ten measured intervals.
* Select each receiver's guard by searching 130- and 148-byte
  FDEs for the two pops, one payload cleanup and final shared
  cleanup reference. Each search has one result. The guards
  themselves are compared using the separate `ArcInner`
  observations. For the converse check at `0x2c8e400`,
  `0x2c90380` and `0x2c8e830`, predict pop and payload calls
  from the corresponding receiver drops. Preserve both
  mismatches of 2 and 45 bytes per unresolved method.
* Link every same-size candidate in each selected family.
  Five alternative layouts for the ten credited methods
  miss 675 bytes in total. All 67 operand shifts by eight
  fail with 68 mismatches and all 21 wrong pop references
  fail with 42. A single-bit change at each byte position
  fails 2,596 comparisons. Original payload types, compiler
  settings and whole-crate equivalence remain unknown.

## Offline replay

Run at the repository root with GNU readelf, Python 3.14,
Capstone 5.0.7, pyelftools 0.33, Rust 1.95.0 and a populated
Cargo cache. Each replay uses independent build directories
for this unbounded probe. The commands reconstruct these inputs.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-niche-release-link
for rep in a b; do
    w=$(mktemp -d)
    CARGO_TARGET_DIR="$w/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
      cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-blocking/Cargo.toml
    CARGO_TARGET_DIR="$w/allocator" cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    bash "$p/build.sh" "$w/tokio/release/deps" "$w/allocator/release/deps" "$w/probe"
    python3 -B "$p/rebuild.py" --target-dir "$w/probe"
    python3 -B "$p/verify.py"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
