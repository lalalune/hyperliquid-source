# RE-002 · Tokio OwnedTasks binding and current-thread spawn

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Fifteen OwnedTasks::bind and four current-thread spawn FDEs
match all 8,574 bytes after placement. The original bodies
matched 7,846. The [comparison](linked-comparison.json) records
the complete fields, every helper prediction and all control
digests. The [log](offline.log) and [packed image](linked-code.bin)
cover the same nineteen ranges in increasing address order.

## Method and limits

* The original unlinked bodies and ELF fields are from
  [Wave 6](../RE-002-node115-rust-vendor-wave6-census/),
  [Wave 17](../RE-002-node115-concrete-crates-wave17-census/)
  and [Wave 20](../RE-002-node115-wave20-vendored-deps-census/).
  No new Rust compilation is claimed. The original licenses,
  compiler candidates and unsuccessful comparisons remain
  unchanged. Missing destination names stay null.
* Fourteen separate dispatch methods establish two groups of
  paired constructors. In eight dispatches near 0x16bc370 the
  multi-thread arm calls OwnedTasks::bind through a 239-byte
  wrapper. The current-thread arm handles creation in spawn.
  Six more dispatches near 0x5a5e290 have two wrappers which
  lead to separate constructors in the 0x5964d40 range.
* Each output withholds its entire FDE. Resolve the first
  table operand using the RELATIVE schedule pointers. Require
  seven method pointers at FDE starts per table. For each
  scheduler family the other constructors reference all
  but one table. The remaining table must share its output
  callback with the opposite arm after resolving a possible
  five-byte jump.
* Use the other scheduler arm's cleanup as a witness. Compare
  every complete same-length helper outside the constructor
  families. Require the same instructions, direct references,
  loads and indirect references with exactly one switch of the
  Arc::drop_slow slot. Two independent callers at 0x5ce1f50
  and 0x5cf78f0 identify these slots. Only the auxiliary shape
  comparison zeros external branch and RIP-relative memory
  displacements. The final measured image has no masks.
* Separate a leading indirect copy when present. The following
  compiler field profile must agree with every registered peer
  of that scheduler family. All shared operands require unanimous
  destinations. The [independent verifier](verify.py) checks
  GNU readelf records, Capstone disassembly, all 28 task tables
  and every field. Shifting each of the 200 fields by eight bytes
  changes 210 positions. Every other scheduler table and opposite
  cleanup produces 136 rejected images with 261 differences.
  One bit flipped at each of the 8,574 positions fails every time.

The nineteen prior registrations are the denominator here.
The unmatched constructors, capture types, original versions and
full package equivalence remain unresolved.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-owned-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-concrete-crates-wave17-census \
      research/work-items/RE-002-node115-rust-vendor-wave6-census \
      research/work-items/RE-002-node115-wave20-vendored-deps-census \
      | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
