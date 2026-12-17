# RE-002 #3929 · HeaderMap oneshot cleanup

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static ELF comparisons only. Neither captured nor local executable was run.

## Evidence

The [forwarder](../RE-011-i3922-forwarder-response-drops/) at 0x174f360 and this 187-byte FDE at 0x2e71fd0 both agree outside the four relocation fields of a `futures_channel::oneshot::Receiver<http::HeaderMap>` cleanup. The [prior audit](../RE-001-node115-foundation-fde-twins/rule-h-component-before.json) retired the alias because the +143 and +169 operands resolve to different slots. That alias remains retired.

A distinct [Body harness](../RE-002-node115-tokio-hyper-body-wake/harness/) with Hyper 0.14.16, futures-channel 0.3.31 and Rust 1.95.0 emitted a typed cleanup for which **both** calls reach a 490-byte Arc::drop_slow. Its compiler section agrees at 444/490 bytes and every byte outside relocations with the corresponding destination 0x2e6f390. The forwarder instead reaches 0x2e8a1b0, spanning 204 bytes. The old 196-byte trailers path at 0x2e89f50 remains an extent mismatch in this build.

The +177 call in each executable resolves to the unwind PLT entry. The +183 call reaches the 20-byte panic cleanup method with the same 36-byte message. In addition, the 470-byte node caller at 0x2e73410 reaches both this wrapper and the [MPSC cleanup](../RE-002-node115-tokio-channel-pairs/) at 0x2e71830. The 526-byte local Body caller also reaches both typed wrappers. The caller extents differ, so the shared roles provide context only.

Both the [unmodified object](bodies.bin) and [local linked wrapper](local.json) agree at 171/187 raw positions. All 171 bytes outside the four ELF relocation fields match. The [records](records.json) preserve both helper comparisons with no additional windows. The four operands remain unresolved. No target operand entered the build. The original payload type and graph cannot be identified uniquely.

## Replay

Run from repository root with Rust 1.95.0, cached Cargo dependencies, GNU readelf and objdump, Python 3.11 or newer, pyelftools 0.33 and Capstone 5.0.7. Use fresh paths for builds. Reuse the Body roots without `--build`.

```sh
p=research/work-items/RE-002-node115-tokio-oneshot-headers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for tag in a b
do
    python3 -B "$p/compare.py" --build --target-dir "work/oneshot-headers-$tag"
done
```

The [offline log](offline.log) includes the full Body replay, 171 literal mutations and four omitted-field failures. Both retained roots passed `--strict-local`. Default replay checks each build's symbol references, compiler sections, linked executable and regenerated deterministic evidence.
