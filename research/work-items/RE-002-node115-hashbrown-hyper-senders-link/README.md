# RE-002. Sender cleanup in the Hyper transport harness

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [rebuild](rebuild.py) takes five entire compiler symbols from the
locked w6_h2_hyper_tokio_exact probe. Each symbol must produce every
expected compatible FDE. The [report](linked-comparison.json) preserves
the registered IDs and prior records of the 69
[same-extent census](../RE-002-i3929-harness-same-extent-census/) methods
and two [supervision](../RE-001-node115-foundation-supervision/) methods.
Their dependency assignments remain vendored-crates and rust-core
respectively. No additional ranges are counted. The source symbols name
concrete compiler examples. Several generic types share the same output,
so the code does not uniquely identify their payloads.

| Example | FDEs | Bytes each | Needs additional Arc choices |
| --- | ---: | ---: | ---: |
| Tokio oneshot Sender, first layout | 7 | 142 | 5 |
| Tokio oneshot Sender, second layout | 10 | 155 | 2 |
| Optional Tokio oneshot Sender | 16 | 155 | 16 |
| futures-channel MPSC Sender | 28 | 233 | 12 |
| Optional Hyper Body Sender | 10 | 306 | 0 |

## Evidence

Earlier MPSC compiler sections have a six-byte difference at offsets
100–105. Their `xor edx, edx` and `xchg [rcx+0x58], rdx` leave 168
different bytes across 28 FDEs after applying all the verified fields.
The locked compiler example uses `lock and [rcx+0x58], -3`. Both archive
versions retain identical relocation geometry. The other 43 earlier
compiler sections agree with the new examples. Separate comparisons
preserve the original bytes, scores and the two previously observed
supervision call bindings for each repeated Arc slot.

Compiler-compatible helpers and fixed imports resolve 36 starts.
Nineteen initial trials have nonzero residuals. Sixteen have no matching
212-byte Arc slow release in the compiler-compatible set. In those 35
cases the verifier adds only Arc release slots from registered methods
or the [screened release cohort](../RE-002-node115-wave20-deque-cleanup-link/).
The latter includes independent locked-decrement and allocation-release
checks. All 172 possible slots point outside this cohort. No measured
operand generates a trial. Prior destination observations are compared
after independent full-body equality.

Across 8,676 ordered alternatives in disjoint symbol groups, 21 initial
assignments succeed and 50 require whole-body selection. The verifier
retains the initial failures, complete ordered domains, baseline score
and losing score digests. All 390 fields resolve. Final bytes and
SHA-256 values agree with no masks. All 608 incorrect destinations and
14,608 one-bit edits fail.

| Stage | Equal bytes out of 14,608 |
| --- | ---: |
| Prior compiler sections | 12,889 |
| New compiler sections | 13,057 |
| New compiler sections with common references | 13,742 |
| Prior compiler sections after placement | 14,440 |
| New compiler sections after placement | 14,608 |

## Offline replay

Use Linux x86-64, Rust 1.95.0 and Python 3.14 with pyelftools 0.33 and
Capstone 5.0.7. Use the pre-placement registry because the present registry
may already include these ranges. The [log](offline.log) records two
independent sets of compiler outputs. To rebuild from the Wave 20 A
harnesses, run the following in a new temporary directory per repetition.
The harnesses use native release. No node or probe execution is involved.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-hyper-senders-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-hyper-senders.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
for h in w6_h2_hyper_tokio_exact
do
  CARGO_TARGET_DIR="$tmp/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
      --manifest-path "$p/harness/$h/Cargo.toml" --release --offline --locked
done
claims=fd1e2a6addca5a1acb868becef0b89a0b034f4a5
git archive "$claims" \
    research/byte-windows.json \
    research/work-items/RE-002-i3929-harness-same-extent-census/bodies.bin \
    research/work-items/RE-002-i3929-harness-same-extent-census/census.json \
    research/work-items/RE-001-node115-foundation-supervision/rebuilt.hex \
    research/work-items/RE-001-node115-foundation-supervision/records.json \
    | tar -x -C "$tmp"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp" --claims "$tmp"
```
