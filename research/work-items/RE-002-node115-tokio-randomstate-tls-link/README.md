# RE-002 · Tokio RandomState initialization wrapper

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Identify a [new 60-byte rust-core FnOnce method](windows.json) at
0x5cf3310 from the [Tokio 1.53.1 build](../RE-002-node115-tokio-runtime-link/README.md).
The [compiler bytes](source-code.bin) match 44 bytes before relocation.
All 60 [linked bytes](linked-code.bin) match unmasked.

## Independent placement

* Find the unique aligned run of four compiler sections from
  Tokio unit 03. The 60-byte FDE immediately before it occupies
  the position of the RandomState wrapper. The source names its
  slow path in Tokio unit 12.
* All 13 matching 83-byte slow helpers call the same entropy
  provider. Only 0x5cdf2a0 belongs to a four-method run with
  the neighboring storage methods. Both runs are unique over
  .text. The measured FDE is excluded from the searches.
* Two disjoint wrappers at 0x1879450 and 0x1d92440 agree on a
  signed offset of −1104 into TLS. The std object defines
  RandomState KEYS as 24 bytes in .tbss. The
  [report](linked-comparison.json) preserves these witnesses,
  the candidate methods, all fields and controls.

## Verification

[Replay](rebuild.py) reuses the [TLS checks](../RE-002-node115-clap-randomstate-tls-link/README.md)
and links the unmodified Tokio object with rust-lld. The fixture
supplies the missing symbol definitions and PT_TLS geometry.
The slow path precedes the measured entry. The entire emitted
method matches the Python prediction at the inferred offset and
again at an offset eight bytes higher.

All twelve malformed forms, six incorrect TLS instructions and
three eight-byte perturbations fail. The twelve other helper
addresses produce 44 combined differences. The one-byte shift
fails as well.

```sh
p=research/work-items/RE-002-node115-tokio-randomstate-tls-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py" --build-dir work/randomstate-tokio
python3 -B "$p/rebuild.py" --objects work/randomstate-tokio/x86_64-unknown-linux-gnu/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both offline build roots reproduced all three output hashes.
A separate audit verified source and target offsets, direct
linkage, all 60 individual source byte mutations and registry
conflicts in ID, start and digest. No captured executable was run.
