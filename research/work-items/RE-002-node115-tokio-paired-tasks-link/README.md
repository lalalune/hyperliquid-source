# RE-002 · Tokio task binding through fourteen dispatch pairs

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

All fifteen archived OwnedTasks::bind methods selected below
match exactly. The original compiler images matched 5,481 of
6,068 bytes. The [report](linked-comparison.json) contains all
field values, helper comparisons and rejected alternatives.
The [offline log](offline.log) and [linked image](linked-code.bin)
cover the same fifteen FDEs in ascending address order.

## Method and limits

* Use unmodified compiler sections and ELF fields from
  [Rust TLS](../RE-002-node115-rust-tls-runtime-census/),
  [Wave 5](../RE-002-node115-rust-vendor-wave5-census/),
  [Wave 6](../RE-002-node115-rust-vendor-wave6-census/)
  and [Wave 20](../RE-002-node115-wave20-vendored-deps-census/).
  No new compilation is claimed. Missing destination labels
  remain null. Retain original licenses and unsuccessful trials.
* Fourteen dispatchers identify two sets of wrappers beginning
  at 0x2b3e8b0 and 0x2b3f5d0. Each 227-byte wrapper calls one
  constructor and each 269-byte wrapper calls its counterpart.
  All 28 constructor destinations are distinct. The RELATIVE
  pointers to 0x2b2d660 and 0x2b2d640 identify fourteen task
  tables per scheduler. Require seven method pointers to FDE
  starts for each table.
* Use the [binding predictor](../RE-002-node115-tokio-owned-link/rebuild.py)
  separately for each held-out FDE. Its thirteen same-scheduler
  siblings identify all but one table. The remaining table
  must agree with the opposite arm on the output callback after
  resolving any five-byte jump. The opposite cleanup helper must
  have one unique counterpart matching all instructions and
  destinations except for one Arc release slot. Only this helper
  shape comparison clears RIP-relative memory and external branch
  displacements. The measured comparisons have no masks.
* Require unanimous peer destinations for each common compiler
  field. The [verifier](verify.py) checks every readelf frame,
  Capstone operand, caller and callback. Shifting each of the
  147 fields by eight bytes changes 149 positions. Trying the
  thirteen other tables and the opposite cleanup for each FDE
  rejects 210 images with 403 changed positions. A bit flipped
  separately at each of the 6,068 positions fails every time.

These fifteen FDEs are only the four selected archived inputs
in 0x2cd0b60..0x2cd3aa0. Eight ThinLTO siblings and five other
constructors are outside this count. The concrete futures,
original package revisions and whole-library equivalence
remain unproven.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-paired-tasks-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-rust-tls-runtime-census \
      research/work-items/RE-002-node115-rust-vendor-wave5-census \
      research/work-items/RE-002-node115-rust-vendor-wave6-census \
      research/work-items/RE-002-node115-wave20-vendored-deps-census \
      | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Registration replay

The verifier at f76aaa9f4 stopped at
`registered Wave-20 windows differ from the merge plan` after these
six Wave 20 placements. The fixed replay list now checks this packet's
report and code hashes, prior inputs and controls, then substitutes the
same 2,370 bytes. No original Wave 20 registration was added or removed.
