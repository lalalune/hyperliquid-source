# RE-002 #11363 · Where does Option unwrap enter std?

Foundation dependency comparison for Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d2fce813225f42e06457e2f894da9071655bb8e8. Static analysis only.

## Evidence

Change types: non-ui

Proof of change: slice-error-formats reached unwrap via 0x64df830.
core-nounwind-links left rust_begin_unwind undefined. Combining the Rust
core and std members resolves it locally. ELF virtual addresses follow.

| Caller | GOT | RELATIVE record | Destination |
| --- | --- | --- | --- |
| 0x1680c10 | 0x64df730 | 0x135120 | 0x1680e60 panic |
| 0x1680e60 | 0x64df6b8 | 0x134fb8 | 0x1680e80 panic_fmt |
| 0x1680e80 | 0x64e1f30 | 0x13c488 | 0x5c826c0 rust_begin_unwind |
| 0x5c826c0 | 0x64ec5d8 | 0x15b280 | 0x5c78380 short backtrace wrapper |

The first body moves RDI to RDX and loads 43 bytes at 0x46e992.
The second computes 2*43+1 in RSI. The third stores the argument pair
and packages its address with RDX and flags 01 00. The std entry copies
16 bytes and saves the original pointer. The wrapper calls 0x5c812d0
directly. Names are inferred from compiled symbol and relocation agreement.

Runtime logs: records.json includes input hashes, relocation dumps, trial
and placed bytes, FDE rows and offsets into decoded linked.hex.

## Reproduce

From repository root with Python 3.12.3, GNU binutils 2.42, x86-64 Linux
rustc 1.95.0 (59807616e) and bundled rust-lld. Rust dependencies retain
their licenses. No target execution or Rust source rebuild.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/core-option-unwind
python3 "$p/replay.py" >work/option11363.json
cmp work/option11363.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Two independent extractions, GNU ld -r and sibling core-assert-operators
link runs agree. Use a trial GOT at 0x6500000 and move its origin per
caller by the measured slot difference. Each comparison takes the entire
output function from one link. No masks. Moving each callee by 0x1000
preserves its caller but changes the RELATIVE record. An initial 16-byte
shift overlapped panic_fmt and the linker rejected it.

## Results and limitations

Test results: One direct body matches initially. Four indirect bodies
differ initially. All five match after placement (125 bytes), with 12
endpoint flips rejected across six proposed windows (96 bytes). Exclude
the existing literal and writer-failure-got pair at 0x64df6b8. No text
registration, global layout, runtime or gate claim. Next compare the
two payload tables referenced by the unverified handler at 0x5c812d0.
