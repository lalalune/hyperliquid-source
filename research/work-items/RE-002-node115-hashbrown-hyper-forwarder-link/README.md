# RE-002. Forwarder cleanup methods reached from Hyper Body

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[Rebuild](rebuild.py) takes the three receiver cleanup methods reached
at compiler offsets 93, 564 and 650 in the 694-byte Hyper Body destructor.
Each must come from an entire symbol of the locked w6_h2_hyper_tokio_exact
release build. This comparison reads no selected target operands from
[the Body report](../RE-002-node115-hashbrown-hyper-body-link/).

| Compiler method | FDEs | Bytes each | Earlier canonical |
| --- | ---: | ---: | ---: |
| h2 RecvStream | 24 | 108 | 0x174def0 |
| futures-channel MPSC Receiver | 27 | 90 | 0x174d520 |
| futures-channel oneshot Receiver | 22 | 187 | 0x174f360 |

These 73 first-party evm-rpc records retain their IDs and ownership.
There are three [forwarder methods](../RE-011-i3922-forwarder-response-drops/)
and 70 [FDE twins](../RE-001-node115-foundation-fde-twins/). There is no
additional dependency credit. The verifier checks the original compiler
bytes, all earlier relocation offsets, widths, kinds and addends, and
the corresponding canonical method for every twin. The earlier recorded
destinations are checked only after final equality. Identical compiler
examples can arise from different crate versions and instantiations.

## Reference evidence

The verifier checks independent input hashes and candidate sets before
scoring an entire caller.

* Three separate [transport callers](../RE-002-node115-hashbrown-wave20-transport-link/)
  at 0x1470e00, 0x14742d0 and 0x2e71ae0 agree on the OpaqueStreamRef
  drop slot at 0x64dfd68. Each full caller, its GOT field and the
  RELATIVE destination are checked. The pointed-to method differs
  from the probe.
* The Arc alternatives use compiler-compatible methods followed by
  the sorted remaining registered and previously screened release
  methods. The [deque study](../RE-002-node115-wave20-deque-cleanup-link/)
  contributes the independent locked-decrement and allocation-release
  witnesses.
* MPSC alternatives include compiler and registered Receiver::drop
  methods. Further variants must be within four FDEs of a registered
  receiver, have a matching eight-byte prefix and span 512–2,048 bytes.
  They must reference both syscall and sched_yield imports. A hoisted
  GOT load into RBX is accepted only when the decoded loop has a forward
  branch into a polling block, a backward branch to call RBX and no
  intervening RBX write.

That extra case admits 0x1714b80, corroborated by the syscall and
sched_yield slots. The direct-call-only attempt had five residual bits
at 0x16f49a0. Its failure is retained. The [report](linked-comparison.json)
lists complete candidate domains generated independently of the measured
operands. There are 13,447 ordered alternatives across disjoint symbol
groups. Twenty-two methods match the initial assignment and 51 require
whole-body selection. The solver retains baseline and losing score digests
and requires final byte and SHA-256 equality with no masks. All 415 fields
pass, and all 612 wrong destinations and 9,136 single-bit changes fail.

| Stage | Equal bytes out of 9,136 |
| --- | ---: |
| Original compiler sections | 7,595 |
| Common references only | 8,445 |
| All fields placed | 9,136 |

## Offline replay

Use Linux x86-64, Rust 1.95.0 and Python 3.14 with pyelftools 0.33 and
Capstone 5.0.7. Use the pre-placement registry because the present registry
may already include these ranges. The [log](offline.log) records two
independent sets of compiler outputs. To rebuild from the Wave 20 A
harnesses, run the following in a new temporary directory per repetition.
The harnesses use native release. No node or probe execution is involved.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-hyper-forwarder-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-hyper-forwarder.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
for h in w6_h2_hyper_tokio_exact
do
  CARGO_TARGET_DIR="$tmp/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
      --manifest-path "$p/harness/$h/Cargo.toml" --release --offline --locked
done
claims=b926ab00ff8d89e82b1f4030904f9d8386d6dbb2
git archive "$claims" \
    research/byte-windows/fde-twins-component.json \
    research/byte-windows/fp-evm-rpc.json \
    research/work-items/RE-001-node115-foundation-fde-twins/windows-component.json \
    research/work-items/RE-011-i3922-forwarder-response-drops/bodies.bin \
    research/work-items/RE-011-i3922-forwarder-response-drops/records.json \
    | tar -x -C "$tmp"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp" --claims "$tmp"
```
