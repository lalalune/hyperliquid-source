# RE-002 · Tokio task output recovery

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reconstruction from archived compiler outputs. No node execution.

## Result

The [linked code](linked-code.bin) reproduces the 42 remaining
registered Tokio try_read_output FDEs in the pinned ledger. The
unlinked templates matched 13,817 of 15,529 bytes. After placement
all 15,529 bytes match, including all 439 relocation fields.
The [log](offline.log) lists every exclusive address range.
The [comparison](linked-comparison.json) keeps the compiler inputs,
sibling callbacks and wrong-placement digests.

## Evidence

* Reuse unlinked compiler bodies and field metadata from
  [runtime](../RE-002-node115-rust-tls-runtime-census/),
  [Wave 2](../RE-002-node115-thinlto-wave2-census/),
  [Wave 5](../RE-002-node115-rust-vendor-wave5-census/),
  [Wave 20](../RE-002-node115-wave20-vendored-deps-census/) and
  [Z-forks](../RE-002-node115-zforks-wave3-byte-matches/).
  The archive pins include all ten files. Their original results
  and upstream licenses are unchanged. This replay performs
  placement only. Absent destination symbol names remain null.
* Hold the complete measured FDE out of its own prediction. Use
  unanimous destinations from the other methods with the same
  relocation-kind sequence for GOT fields. Bind the unwind calls
  via the ELF PLT entry for _Unwind_Resume. The previously matched
  [harness](../RE-002-node115-tokio-harness-link/) at 0x5cdb4c0
  checks the PLT destination and final panic data pair.
* There are seven copies each of the join-handle panic string and
  the Tokio task/core.rs location at line 427, column 22. Sort
  each set by address. Split the 43 registered methods, including
  the harness, at their six largest address gaps. Test the nth
  pair on the nth group. Every other message and location is a
  negative control, including identical data placed elsewhere.
* Scan RELATIVE slots for references to the output methods or
  five-byte jumps to them. All 128 matching task tables have
  seven method pointers at FDE starts. With output in slot three,
  the abort callback in slot five leads to a separate drop
  helper. Its first two direct targets either agree, identifying
  the required cleanup, or yield a payload helper and a second
  method establishing the expected cleanup length.
* When those two targets differ, use the slow join callback in
  slot four to find the related stage update. Across those
  updates the second helper has a direct tail jump to the first
  at a consistent instruction offset for each cleanup length.
  The observed length and jump offset pairs are (42, 15),
  (47, 15), (169, 111) and (175, 117). Search all complete FDEs
  of that length for a tail jump to the payload helper at the
  independently established offset. Exactly one survives in
  each case. Multiple task tables for one output method must all
  predict the same address. Two short methods also call the
  payload helper directly.
* [Independent verification](verify.py) checks GNU readelf FDE
  and RELATIVE records, Capstone instruction boundaries, callback
  branches, source data and linked bytes. Moving each field by
  eight bytes yields 461 differences. The 504 alternate panic
  operands and 21 alternate jump layouts yield 1,675 differences.
  All 15,529 one-bit mutations fail equality.

The placement order and callback roles are target-specific
inferences. The generated symbols identify prior compiler candidates.
These results leave unregistered variants, helper bodies, original
crate versions and complete package equivalence open.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-output-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-rust-tls-runtime-census \
      research/work-items/RE-002-node115-wave20-vendored-deps-census \
      research/work-items/RE-002-node115-thinlto-wave2-census \
      research/work-items/RE-002-node115-rust-vendor-wave5-census \
      research/work-items/RE-002-node115-zforks-wave3-byte-matches | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Registration replay

At 2049bc1c0 the consolidation verifier rejected the proposed registry
with `registered Wave-20 windows differ from the merge plan`. Its fixed
packet list could not reproduce these seven task outputs, seventeen
[variant methods](../RE-002-node115-json-variant-ends-link/) and two
[parser terminators](../RE-002-node115-json-parser-terminators-link/).
The replay checks all three report and image hashes, previous source
hashes, controls and full linked bodies before substituting the 26
entries (10,014 bytes). The original Wave 20 membership is unchanged.
