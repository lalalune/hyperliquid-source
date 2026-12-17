# RE-002. Raw log4rs and Rust writer dispatch

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Twelve .text FDEs equal 32/32 [compiler bytes](bodies.bin) without
relocations or rewriting. The functions are small and have many
aliases. Each role relies on independent table and neighbor evidence.

| Method | Unique FDE starts | Receiver evidence |
| --- | --- | --- |
| is_pre_process | 0x159ecd0 | SizeTrigger |
| flush | 0x15b48e0, 0x15b4cf0 | ConsoleAppender, RollingFileAppender |
| is_write_vectored | 0x4736c30 | MaxWidthWriter, LeftAlignWriter, RightAlignWriter |
| flush | 0x473a290 | RightAlignWriter |
| is_write_vectored | 0x47461f0, 0x474c150 | WriterLock, LogWriter |
| set_style | 0x474d170 | LogWriter |
| is_write_vectored | 0x5ca7750, 0x5ca8920 | Stderr, Vec&lt;u8&gt; |
| flush | 0x5ca7760, 0x5ca8a90 | Stderr, Vec&lt;u8&gt; |

## Evidence

The [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
thinlto_sv1 probe uses log4rs 1.3.0 and the Rust 1.95.0 standard
library. The [replay](rebuild.py) checks all four object hashes. It
reads each selected full STT_FUNC section through the compiler's
.data.rel.ro table relocations. For each raw alias with a relative
pointer at the first selected slot, it checks the receiver size and
alignment, drop slot presence, each method FDE and the complete
functions at offsets 24 and 32. Those two methods match outside their
compiler relocation fields in all twelve accepted tables. All measured
slots agree byte for byte. Seven same-layout candidates fail one or
more checks. Each compiler table has exactly one accepted native pair.

The [records](records.json) retain the full alias lists and prior
Wave 20 A rejections. Two one-byte returns and the three-byte
is_pre_process had been ambiguous among core::mem::drop or unty
type_equal templates. Only the dispatch context supports the narrower
roles. One compiler section named FileAppender::flush serves the
RollingFileAppender table at 0x63ffc70. The log4rs standard writer
tables reuse std::io::Write::is_write_vectored and the five pattern
writer tables share a single such FDE. The two RightAlignWriter layouts
also share flush. Each unique target is measured once. Of 336 identical
raw candidate FDEs across three byte sequences, 324 stay outside this
packet. All 256 single-bit and 24 extent mutations fail.

The records retain the other slots for context only. Some neighbors
have unequal extents including pattern writer write_fmt, two pattern
destructors, the rolling appender and LogWriter destructors, and
WriterLock write_all_vectored. Exact dependency versions in the
original build and the remaining symbol bindings stay open.

## Offline replay

Use Python 3.14 with pyelftools 0.33 and Rust 1.95.0 on Linux x86-64.
Repeat with a fresh directory. The [offline log](offline.log) covers
both retained compiler roots. No node or probe execution is required.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-io-dispatch-raw
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/io-dispatch-raw.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
