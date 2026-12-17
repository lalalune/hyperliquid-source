# RE-002. HTTP request and response cleanup variants

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [verifier](rebuild.py) compares 51 complete FDEs reached through four
compiler sections of the locked w6_h2_hyper_tokio_exact harness. This
preserves all 20 evm-rpc records and all 31
[same-extent census](../RE-002-i3929-harness-same-extent-census/) records.
Eighteen of those 31 carry vendored-crates attribution and 13 carry
rust-core attribution. There are no additional address ranges. The two
[evm-rpc canonical records](../RE-011-i3922-forwarder-response-drops/)
sit at 0x174eff0 and 0x174f040. Their earlier fields and 18
[FDE twins](../RE-001-node115-foundation-fde-twins/) remain independently
checkable.

| Compiler layout | Bytes per FDE | Count | Expanded search |
| --- | ---: | ---: | ---: |
| HTTP response | 128 | 19 | 6 |
| HTTP request | 66 | 10 | 1 |
| Optional HTTP request | 79 | 9 | 0 |
| Boxed optional Hyper Body | 70 | 13 | 1 |

## Callee selection

Forty-three callers place using only direct imports, GOT references and
compiler-compatible callee bodies. Eight failures are retained in the
[report](linked-comparison.json). Two independent sources supply the
additional choices.

* Both the HTTP request and response probes have a second compiler symbol
  using h2::RecvStream. It must supply identical unlinked bytes and the
  complete relocation layout of the Hyper Body version. At the payload
  fields those alternatives identify 24 compatible 108-byte receiver
  destructors. Three responses and one request need one of these methods.
* For separate helper variants, require a complete FDE between two
  thirds and four thirds of the length of the compiler example. At least
  three distinct nonoverlapping eight-byte compiler sequences and at
  least one fifth of the available sequences rounded down must occur.
  Each sequence must come from outside the compiler relocation fields.
  A decoded unwind transfer to the independent import is required. No
  measured caller is eligible. This handles three references to Body
  variants and one to another header cleanup variant. These bodies
  provide external references only.

| Caller | Selected h2::RecvStream cleanup |
| --- | --- |
| 0x15bf880 | 0x15be0b0 |
| 0x1733940 | 0x1732500 |
| 0x2abe590 | 0x2ab0590 |
| 0x2abd850 | 0x2ab0590 |

The compiler type spelling alone cannot prove the original payload.
All 51 earlier compiler sections and all 337 relocation descriptors agree.
Earlier twin observations are compared after the new whole-body placement.
There are 3,228 ordered alternatives across disjoint symbol groups. One
initial assignment succeeds and 50 require whole-body selection. The
verifier retains the ordered domains, baseline scores and losing score
digests. No target operand generates a candidate. Complete byte and
SHA-256 equality are required with no masks. All 502 incorrect
destinations and 4,713 one-bit edits fail.

| Stage | Equal bytes out of 4,713 |
| --- | ---: |
| Original compiler sections | 3,456 |
| Common references | 4,133 |
| All fields placed | 4,713 |

## Offline replay

Use Linux x86-64, Rust 1.95.0 and Python 3.14 with pyelftools 0.33 and
Capstone 5.0.7. Use the pre-placement registry because the present registry
may already include these ranges. The [log](offline.log) records two
independent sets of compiler outputs. To rebuild from the Wave 20 A
harnesses, run the following in a new temporary directory per repetition.
The harnesses use native release. No node or probe execution is involved.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-hyper-http-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-hyper-http.XXXXXXXX")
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
    research/byte-windows/fde-twins-component.json \
    research/byte-windows/fp-evm-rpc.json \
    research/work-items/RE-001-node115-foundation-fde-twins/windows-component.json \
    research/work-items/RE-011-i3922-forwarder-response-drops/bodies.bin \
    research/work-items/RE-011-i3922-forwarder-response-drops/records.json \
    research/work-items/RE-002-i3929-harness-same-extent-census/bodies.bin \
    research/work-items/RE-002-i3929-harness-same-extent-census/census.json \
    | tar -x -C "$tmp"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp" --claims "$tmp"
```
