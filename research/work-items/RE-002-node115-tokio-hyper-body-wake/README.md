# RE-002 #3929 · Hyper Body wake path

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only. No captured or compiled executable was run.

## Evidence

The [earlier same-extent census](../RE-002-i3929-harness-same-extent-wave2/) compared a complete 526-byte Body drop at 0x2e89980. Its only differences outside relocations were the six bytes at +244 through +249. Node #115 uses a locked bit clear at the AtomicWaker state word. The control zeroes a register and exchanges it into the word. The [bounded sender](../RE-002-node115-tokio-bounded-send/) shows the same distinction.

The [probe](harness/src/main.rs) retains drops for Hyper 0.14.16 Body with stream support, H2 RecvStream and the header-map oneshot receiver. It pins futures-channel and futures-core 0.3.31. The unmodified compiler section matches 452/526 bytes, up from 446. All 442 bytes outside the 21 four-byte relocation fields agree. The local executable matches 461 raw bytes in the retained run. Neither is raw-equal. No target operand is inserted and all fields remain unresolved.

The four jump table arms begin at +30, +177, +63 and +102 in both executables. The local symbols and call paths identify three Arc helpers and an unwind-only Receiver cleanup. Each independently agrees with the corresponding target FDE outside its own relocations. The [records](records.json) also preserve four helper extent failures.

| Helper | Target | Local / target size | Status |
| --- | --- | --- | --- |
| Arc cleanup | 0x2e8a940 | 111 / 111 | 95 raw bytes |
| Arc cleanup | 0x2e8a590 | 107 / 107 | 95 raw bytes |
| Arc cleanup | 0x2e8a7e0 | 337 / 337 | 297 raw bytes |
| Receiver cleanup | 0x2e893d0 | 90 / 90 | 71 raw bytes |
| RecvStream | 0x2e898b0 | 109 / 108 | Different extent |
| Receiver Drop | 0x2e99de0 | 1357 / 735 | Different extent |
| Trailers receiver | 0x2e89f50 | 187 / 196 | Different extent |
| Extra cleanup | 0x2e8a0b0 | 231 / 235 | Different extent |

No helper receives credit here. In particular, the 90-byte Receiver cleanup has the same compiler bytes as a [forwarder drop](../RE-011-i3922-forwarder-response-drops/) but reaches 0x2e99de0 in this instance and 0x1714e50 in that group. The receiver wrapper shares the same Drop callee and Arc slot with its own Body caller in each executable. The missing Drop implementation prevents a stronger claim.

## Compiler alternatives and replay

Rust 1.95.0 with three final-crate codegen units and LLVM cold callsite thresholds 60, 80 and 120 emitted identical Body sections, SHA-256 `521d6294c865323ab4193f30c9db3dc3511847e628434549aa8ab67aec0c38f2`. The [nine-build comparison](matrix.log) keeps the six alternate extent failures. With three units the default and threshold 40 emitted 493 bytes, 30 emitted 478 bytes and 225 emitted 589 bytes. Two or sixteen units at 60 emitted 694 bytes. This probe cannot identify the original compiler flags or exact Hyper fork.

Run from repository root using cached Cargo dependencies, GNU readelf, Python 3, pyelftools 0.33 and Capstone 5.0.7. Use fresh paths for builds.

```sh
p=research/work-items/RE-002-node115-tokio-hyper-body-wake
(cd "$p" && sha256sum -c MANIFEST.sha256)
for tag in a b
do
    python3 -B "$p/compare.py" --build --target-dir "work/body-wake-$tag"
done
python3 -B "$p/matrix.py" work/body-wake-controls --build
```

Omit `--build` to recheck existing roots. Two independent builds at threshold 60 passed `--strict-local`, which also compares the [local build provenance](local.json). Default replay validates each local link against its own compiler sections and compares the regenerated [bytes](bodies.bin) and deterministic records. See the [offline log](offline.log) for the original mismatch, all 442 literal byte flips and 21 omitted-field controls.
