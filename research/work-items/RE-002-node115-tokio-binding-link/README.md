# RE-002 · Tokio task creation across two scheduler paths

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis from archived compiler bodies. No captured code ran.

## Result

Eight Cell::new and seven bind_new_task methods match all 7,547
bytes in their complete FDEs. Originally 6,936 matched. The
[linked code](linked-code.bin), [comparison](linked-comparison.json)
and [log](offline.log) record all unmasked images, exclusive
bounds, placements and control digests.

## Method

* Reuse unlinked compiler objects and field records from
  [runtime](../RE-002-node115-rust-tls-runtime-census/),
  [Wave 6](../RE-002-node115-rust-vendor-wave6-census/) and
  [Wave 20](../RE-002-node115-wave20-vendored-deps-census/).
  The archive preserves existing licenses and results. No new
  Rust compilation is claimed. Unavailable compiler destination
  names are null.
* Seventeen dispatch callers near 0x15c8880 each call one
  current-thread entry beginning in the 0x15e6140 family and
  one multi-thread entry beginning in the 0x1600a80 family.
  Each current-thread method calls a constructor in the
  0x15fc070 family. Require exactly seventeen distinct constructors
  and seventeen distinct multi-thread methods.
* Exclude the entire measured function from its own prediction.
  Each scheduler has seventeen RELATIVE schedule slots with
  targets at 0x15e5eb0 or 0x15e5ed0. Require seven method pointers
  at FDE starts per table. The other sixteen callers in each
  family select sixteen distinct tables. Predict the remaining
  one. Check independently that slot three resolves to the same
  output helper in both scheduler paths after a possible direct
  jump.
* Follow the cleanup call in the other scheduler path. Search
  every complete same-length FDE outside the two families for
  a matching cleanup. Require the same instruction shape,
  direct destinations, data references and indirect targets,
  except for exactly one complementary Arc::drop_slow slot.
  Separate callers at 0x5ce1f50 and 0x5cf78f0 establish the two
  GOT slots. For auxiliary helper shapes only, zero external
  branch displacements and RIP-relative memory displacements.
  Keep both raw and normalized digests. The matching helper
  must be unique.
* Other fields must agree in all disjoint registered peers with
  the same compiler relocation-kind sequence. The archive retains
  the prior negative results, which the placements do not erase.
* [Independent verification](verify.py) checks GNU readelf
  records, Capstone disassembly, all 34 task tables, every
  paired dispatch and every raw compiler digest. Moving each of
  the 153 fields individually by eight bytes yields 156
  differences. The other sixteen tables and opposite cleanup
  for each method give 255 rejected images with 494 differences.
  Single-bit changes fail at each of the 7,547 byte positions.

This result covers the fifteen named methods. It does not prove
unmeasured bodies, inferred type names or package equivalence.
The [six ThinLTO methods](../RE-002-node115-tokio-binding-thinlto-link/)
have a separate comparison against their earlier placements.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-binding-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-rust-tls-runtime-census \
      research/work-items/RE-002-node115-rust-vendor-wave6-census \
      research/work-items/RE-002-node115-wave20-vendored-deps-census \
      | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Registration replay

The verifier at 1342f7741 stopped at
`registered Wave-20 windows differ from the merge plan` after the
14 Wave 20 substitutions. The fixed replay list could not reproduce
these four bindings and ten [owned task](../RE-002-node115-tokio-owned-link/)
methods. Replay now pins both reports, validates the original inputs,
linked digests and controls, and substitutes the same 5,366 bytes.
The Wave 20 interval and exclusion counts are unchanged.
