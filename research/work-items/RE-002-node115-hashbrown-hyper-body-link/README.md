# RE-002. Hyper Body cleanup and the atomic flag

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[The transport caller study](../RE-002-node115-hashbrown-wave20-transport-link/)
found a 694-byte cleanup pattern behind several calls. Its compiler
example has six differing bytes outside the relocation fields. The
[checker](rebuild.py) independently rebuilds two locked probes from
the [Wave 20 A census](../RE-001-node115-wave20-unattributed-a-census/).
The whole symbol, its 23 references and each native FDE must agree.
All 20 sites are disjoint from the pre-placement registry. The later
ownership snapshot in the replay below records one first-party evm-rpc
method at 0x174e090. It keeps its existing ID and complete earlier
candidate. Its original 694 compiler bytes and all 23 relocation fields
are checked before placement. The 19 new rust-core methods cover
13,186 bytes under `node115-hyper-body-drop-<address>`. The 13 identical
compiler sections in the primary build count only once per native FDE.

## Independent compiler variants

Both probes use hyper 0.14.29 and tokio 1.53.1. Their Cargo.lock and
complete input files are pinned in the verifier.

* The w6_h2_hyper_tokio_exact probe uses futures-core and futures-channel
  0.3.31. At offsets 244–249 the method uses `lock and [rcx+0x28], -3`.
* The hl_w17_conc probe uses 0.3.34 of both crates. Its 14 compiler
  copies instead use `xor edx, edx` followed by `xchg [rcx+0x28], rdx`.
  The comparison checks the failed raw section, all six differences
  and the SHA-256 of each rejected image after applying the same
  bindings as the primary method.

This change is consistent with AtomicWaker::take in futures-core,
whose release operation at src/task/__internal/atomic_waker.rs line 388
changes from clearing the WAKING bit to swapping in WAITING. The
harness graphs differ in other packages and features. The binary
does not establish a unique Cargo graph or package version.

## Placement evidence

Each independently located four-entry switch must reproduce all
compiler label offsets on instruction boundaries. The first pass
uses only compiler-compatible method bodies, imported symbols and
verified GOT slots. Three callers place with these domains. The
[comparison](linked-comparison.json) retains the other 17 failed
attempts. A separate 90-byte Receiver wrapper calls the same
Receiver::drop symbol, then references the same Arc release method
twice. The linker checks all 27 compatible wrapper FDEs, their
out-of-caller edges, registered Receiver destinations and consistent
release slots before adding any Receiver::drop candidates. The
domain builders do not read a measured caller's operands.

Six registered methods survive that cross-check. For all 20 callers the
selected direct Receiver::drop destination also agrees with the selected
wrapper's own method. The [report](linked-comparison.json) retains both
references and their code hashes. Each caller uses a whole-body trial.
There are 2,180 ordered alternatives across disjoint symbol groups.
The checker records baseline and losing scores by digest and requires
byte and SHA-256 equality after every field is placed. No normalization
is applied to the final check. The 460 references pass and all 700
incorrect placements and 13,880 single-bit changes fail. These counts
exclude the other helper bodies, tables and unwind data.

| Stage | Equal bytes out of 13,880 |
| --- | ---: |
| Primary compiler sections | 12,183 |
| Common references only | 13,051 |
| Alternate atomic variant with all references | 13,760 |
| Primary with all references | 13,880 |

## Offline replay

Use Linux x86-64, Rust 1.95.0 and Python 3.14 with pyelftools 0.33 and
Capstone 5.0.7. Use the pre-placement registry because the present registry
may already include these ranges. The [log](offline.log) records two
independent sets of compiler outputs. To rebuild from the Wave 20 A
harnesses, run the following in a new temporary directory per repetition.
The harnesses use native release. No node or probe execution is involved.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-hyper-body-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-hyper-body.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
for h in w6_h2_hyper_tokio_exact hl_w17_conc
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
