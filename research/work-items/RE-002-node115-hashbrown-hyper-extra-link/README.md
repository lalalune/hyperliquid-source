# RE-002. Hyper Body boxed Extra cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [rebuild](rebuild.py) follows the relocation at offset 465 in the
694-byte [Hyper Body destructor](../RE-002-node115-hashbrown-hyper-body-link/)
in the locked w6_h2_hyper_tokio_exact compiler output. Its callee is
`core::ptr::drop_in_place::<Option<Box<hyper::body::body::Extra>>>`.
All 21 complete 231-byte FDEs matching that compiler symbol are compared.
The later ownership snapshot assigns 0x174fe20 to first-party evm-rpc.
The comparison retains that ID and earlier candidate and verifies all
six original fields and the full compiler section. The 20 new rust-core
methods use `node115-hyper-receiver-drop-<address>` and cover 4,620 bytes.
Compatible generic
types can yield identical machine code. The type and harness identify a
working compiler example. They cannot establish the original crate version.

Each method has two calls to the same Arc slow drop. Both references
must go through the same GOT slot. The only two compiler-compatible
150-byte methods have slots 0x64dfda0 and 0x64e7308. The remaining four
fields are fixed by the allocator, panic and unwind references. Candidate
generation reads neither the selected operands from these FDEs nor the
chosen fields in the Body comparison.

The [report](linked-comparison.json) records both alternatives at every
start, the initial score, the score digests and the selected slots.
Nineteen bodies use the first slot. Two require the second. All 126
fields pass final byte and SHA-256 comparisons without masks. Every
wrong destination (168 controls) and every one-bit edit (4,851 controls)
fails.

| Stage | Equal bytes out of 4,851 |
| --- | ---: |
| Original compiler sections | 4,353 |
| Four fixed references per method | 4,686 |
| All fields placed | 4,851 |

## Offline replay

Use Linux x86-64, Rust 1.95.0 and Python 3.14 with pyelftools 0.33 and
Capstone 5.0.7. Use the pre-placement registry because the present registry
may already include these ranges. The [log](offline.log) records two
independent sets of compiler outputs. To rebuild from the Wave 20 A
harnesses, run the following in a new temporary directory per repetition.
The harnesses use native release. No node or probe execution is involved.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-hyper-extra-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-hyper-extra.XXXXXXXX")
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
