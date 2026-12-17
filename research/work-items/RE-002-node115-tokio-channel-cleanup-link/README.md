# RE-002 · Tokio channel and task cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

The [ten complete FDEs](linked-comparison.json) match [all
1,891 bytes](linked-code.bin) with zero masks. Before linking,
1,680 bytes matched. The two replays start from the unlinked
sections of the TLS runtime and Wave 20 censuses. All original
IDs, source and target hashes, field widths and relocation
offsets remain available. See the [offline checks](offline.log).

## Independent relocation predictions

* Two `mpsc::chan::channel` methods call the nearest member of
  the two local Hyper channel `ArcInner` destructors from the same
  local queues. Addresses and compiler body hashes distinguish
  these functions. Both alternative destinations are tested.
* In the distinct parent functions at `0x14e3600` and
  `0x16fb9f0`, identify the last cleanup call and the three
  repeated queue pops before it. The remaining two or four
  direct calls release the payload. These determine every
  pop and payload reference for the two guards and their
  nearest `ArcInner` drops. The unwind runtime is excluded
  from direct-call counts via two disjoint census callers.
* For the two drain closures at `0x2cdac20` and `0x5aab990`,
  independent callers at `0x2cd9ec0` and `0x5a55820` each
  call the same pop four times before invoking the closure.
* Each abort handle has a unique RELATIVE slot in a task
  table. Four other entries at displacements −40, −24, −8
  and +8 share one direct callee after excluding unwinding.
  That intersection predicts the cell release call.
* The remaining fields use corresponding operands from a
  different compiler instance. Each prediction excludes its
  own comparison interval. The [verifier](verify.py)
  independently decodes operand spans, table entries, destinations,
  unwind intervals and trial failures. Every +8 field shift
  failed, changing 57 bytes over 57 trials. Alternative
  destinations failed 79 times with 294 byte changes. All
  1,891 individual byte positions reject a one-bit change.

The component labels and candidate versions are inherited
from the original censuses. No whole-crate equivalence,
unique version, concrete payload identity or original compiler
graph is established.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-channel-cleanup-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-rust-tls-runtime-census \
      research/work-items/RE-001-node115-wave20-unattributed-a-census \
      | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
