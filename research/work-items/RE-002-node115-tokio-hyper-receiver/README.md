# RE-002 #3929 · Hyper receiver cleanup

Node #115 Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only. Neither the node nor any probe executable was run.

## Question and result

The [Body comparison](../RE-002-node115-tokio-hyper-body-wake/) identified a 90-byte cleanup called on unwind at 0x2e893d0, but the compiler's direct callee spanned 1,357 bytes against a 735-byte node function. The [Hyper tracing harness](../RE-002-i3929-hyper-fork-tracing-log-census/harness/) produces two versions of this path in a single build. Its eleven final-crate wrappers still reach a 1,357-byte callee. All five Hyper wrappers reach a 735-byte callee.

The [comparison](compare.py) takes the `futures_channel::mpsc::Receiver<Result<bytes::Bytes, hyper::Error>>` drop glue from Hyper 0.14.16 codegen unit 03, with the [bounded sender lock](../RE-002-node115-tokio-bounded-send/Cargo.lock). The [original object bytes](bodies.bin) agree with 71/90 bytes at 0x2e893d0 through 0x2e8942a exclusive. All 70 bytes outside five ELF relocation fields agree. The selected local linked copy agrees at 73/90 positions. No predicted operand credit is claimed. All five fields remain unresolved.

| Object operand | Independent checks |
| --- | --- |
| +8 direct call | The local symbol is Receiver::drop. Node destination 0x2e99de0 agrees with 631/735 raw bytes and every byte outside its 26 fields. |
| +38 and +72 indirect calls | Both use one Arc::drop_slow slot. Node destination 0x2e8a7e0 agrees with 297/337 bytes and every byte outside its 11 fields. |
| +80 and +86 unwind | The local object names _Unwind_Resume and panic_in_cleanup. Target equivalence remains open. |

The Body at 0x2e89980 names this cleanup by its +396 call. Its +284 and +307 operands reach the same Receiver method and Arc slot as the wrapper. In each executable the two helpers converge with the [bounded sender](../RE-002-node115-tokio-bounded-send/) on three more cleanup paths spanning 220, 85 and 82 bytes. These call relationships disambiguate the wrapper. No target operands enter any object or executable. No helper gets a new comparison window.

The [forwarder harness](../RE-011-i3922-forwarder-response-drops/) emitted an identical 90-byte section. Its existing window and six twins all reach 0x1714e50, spanning 1,516 bytes. The [records](records.json) keep those seven contexts separate. Their source slice, assignments and comparisons stay unchanged. This packet uses one independently compiled Hyper section for one FDE. It does not identify the original caller's crate version, build flags or full graph. Both futures-channel/core 0.3.31 and 0.3.34 produce the same wrapper and helper sections.

## Replay

Run from the repository root with Rust 1.95.0, offline Cargo dependencies, GNU readelf, Python 3.11 or later, pyelftools 0.33 and Capstone 5.0.7. Each build requires two fresh directory names. Existing roots from the bounded sender packet can be reused without `--build`.

```sh
p=research/work-items/RE-002-node115-tokio-hyper-receiver
(cd "$p" && sha256sum -c MANIFEST.sha256)
for tag in a b
do
    python3 -B "$p/compare.py" --build --target-dir "work/receiver-$tag" --negative-dir "work/receiver-original-$tag"
done
```

The retained checks used two independent 0.3.31 roots and one shared 0.3.34 control. Both passed `--strict-local` with identical [build provenance](local.json). Default replay validates each build against its own symbols, sections and linked executable and compares the deterministic section and records. The [offline log](offline.log) covers the eleven different direct callees, seven excluded contexts, 70 literal mutations and five missing relocation controls.
