# RE-002 #3929 · Hyper HTTP/2 send-stream user error

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The 547-byte FDE at 0x2b911a0 handles an error from a request or response body. It calls 0x2cc9e30, references the length-prefixed message `send body user stream error: `, and passes the address of a stack slot to the cleanup at 0x2c95bb0. The first callee references the boxed Error table at 0x644e708 twice. The second callee loads its first word via the incoming pointer.

The probe instantiates Hyper 0.14.29 with axum-core 0.3.4 boxed bodies and retains the address of the Hyper Error destructor. The default final-crate codegen settings reproduce the earlier same-extent candidate byte for byte. At offset 523 this candidate emits `mov rdi, [rsp+8]`. A single codegen unit for the final crate instead emits `lea rdi, [rsp+8]`, as in the capture. The second opcode byte at offset 524 was the only disagreement outside relocations. The observed difference supports this compiler configuration as a probe. The original build flags are unknown.

The unmodified compiler section agrees on 473 of 547 bytes, up from 472. All 471 bytes outside the 19 relocation fields match. The local executable agrees on 477 bytes in the retained run. No target operand is inserted. Neither comparison is raw-equal. Both callees have different extents in the probe and in the capture, 391 versus 422 bytes for the constructor and 175 versus 208 for cleanup.

`records.json` retains the old failure, new comparison, callee gaps and target data. `local.json` preserves the separate local object and executable evidence. The replay checks the newly linked function against its own object, the captured FDE, the payload and the failed candidate. It rejects every non-relocation byte flip and omitted field.

## Offline replay

Rust 1.95.0, cached Cargo dependencies, GNU readelf, Python 3, Capstone and pyelftools are required. Run from the repository root

```sh
packet=research/work-items/RE-002-node115-tokio-hyper-stream-error
scratch=$(mktemp -d)
for tag in a b
do
    python3 -B "$packet/compare.py" --target-dir "$scratch/$tag" --build
done
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The two compiler roots gave identical object sections and comparisons. Root A also held the default-codegen negative. Root B was a fresh single-CGU build. Use `--strict-local` to require identical build-specific provenance or `--output-dir` to save a separate replay. No probe or captured executable was run.
