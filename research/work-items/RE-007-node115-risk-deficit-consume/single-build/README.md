# RE-007 #3916 · Can one deficit scan emit both Rayon consumers?

Risk, vendored Rayon 1.10.0. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9b53dbdb50e34104c3dcc7deb77f572616579566. Static observations only.

## Reproduce

From repository root, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python
3.12.3, Capstone 5.0.7, pyelftools 0.33. Use the parent packet's pinned
src/node115-risk-deficit-consume and lockfile. No source changes.

```bash
p=research/work-items/RE-007-node115-risk-deficit-consume/single-build
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --offline --release --locked --bin recon --manifest-path src/node115-risk-deficit-consume/Cargo.toml --target-dir work/risk-consume2
bash "$p/build.sh" work/risk-consume1 work/risk-consume2
python3 -B "$p/replay.py" work/risk-consume2/release/deps/recon-ba60d3c696ade892 work/risk-consume{1,2}/release/deps/recon-a6bf2a317b36ea2b >work/joint.json
cmp work/joint.json "$p/result.json"
CARGO_NET_OFFLINE=true python3 -B -m unittest tests/test_risk_deficit_{consume,collect}_115.py -k committed -k records -k corrupted -k manifest
```

## Evidence

Both complete ELF VA ranges follow the parent FDE parser and
[placement records](../consumer-placement/result.json). The bridges call
0x442db80..0x442dc10, whose PLT32 operand at +83 references the exact
Vec<Deficit> specialization at 0x35c3200..0x35c3316. See result.json
for both object sets, full symbols, bytes, relocations and target calls.

## Implementation and comparison

Default ThinLTO emitted 144 and 262 bytes. The latter fails the extent
check. At +0xc6 its JE skips the incoming free and shares the accumulator
test and resume. With 32 codegen units on recon only, JNE takes the free
path and the other arm gets its own accumulator test and resume. Both
32-unit builds reproduce the same 144 and 278 bytes, including both
resume calls. This explains the 16-byte difference in the cleanup CFG.
The original compiler partition remains unknown.

## Results and limitations

Eight focused tests passed (tests.log). Two registered dependency windows,
zero raw-equal, two equal after placement, zero unmatched. 379/422 raw
bytes and 422/422 after the eleven S+A-P or GOT-slot+A-P bindings from
consumer-placement, no masks. All 422 byte flips and 11 shifted bindings
rejected. No added coverage or gate. The outer body is emitted but discarded
in the ordinary final link. The producer remains 1928 versus 880 bytes,
and extra callers and map are stand-ins. Next retain both symbols and
check the actual linked edge and frame metadata.
