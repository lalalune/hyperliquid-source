# RE-002 #11363 · Link the initialized TLS image and check the zero-fill layout

Foundation and shared dependencies, Linux x86-64 node #115 only.
The authenticated target is `artifacts/node/115/hl-node` with SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `979e2fa219541d989738686f494d3d5c00d0d557`. Relevant inputs
were unchanged at `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.

## Evidence

The [jemalloc initializer](../RE-001-i11363-w16-jemalloc-tls-initializer/README.md)
previously accounted for 2,632 of 2,848 initialized bytes and 27 of 34
nonzero words. Other packets linked code against individual preceding
variables. This comparison links **the entire .tdata section** from six
ELF object inputs. All 2,848 bytes agree, including the remaining 216 bytes.
The output SHA-256 is `3a3c3472fbb12b91dc0f2b0ea7e01917a9d6879f53fe59cbd79c17a5a6cb137c`.
Both the output and the target contain 38 nonzero bytes in 34 nonzero
aligned little-endian qwords. There are no masks or initializer fixups.

The section starts at ELF VA 0x63f2ba0, file offset 0x63f0ba0. Offsets
below are relative to the start of PT_TLS. The target thread-pointer
offset is the symbol offset minus 4,480, the aligned PT_TLS memory size.
Instruction addresses are link-time VAs.

| Offset | Size | Proposed owner or padding | Nonzero word offsets | Witness VA |
| ---: | ---: | --- | --- | --- |
| 0 | 40 | [held::HELD](../RE-002-node115-held-helper-link/README.md) | 16 | 0x154d334 |
| 40 | 1 | [std mpmc waker DUMMY](../RE-002-node115-elf-std-tls/README.md) | — | 0x5c8307f |
| 41 | 7 | LLD alignment | — | — |
| 48 | 32 | [std destructors DTORS](../RE-002-node115-elf-std-tls/README.md) | 64 | 0x5ca0d5e |
| 80 | 80 | [Tokio runtime CONTEXT](../RE-002-node115-tokio-context-link/README.md) | 88, 144 | 0x5cfd724 |
| 160 | 48 | [tracing-core dispatcher CURRENT_STATE](../RE-002-node115-tracing-dispatch-link/README.md) | 168, 192 | 0x5d00327 |
| 208 | 1 | [RocksDB perf_level](../RE-002-node115-rocksdb-snappy-text-tail/README.md) | 208 | 0x5d45244 |
| 209 | 7 | LLD alignment | — | — |
| 216 | 2,632 | [jemalloc _rjem_je_tsd_tls](../RE-001-i11363-w16-jemalloc-tls-initializer/README.md) | 27 words | 0x63ef86e |

[Raw results](evidence.json) give every word, the exact linker symbols,
input hashes, witness instruction bytes, field offsets and enclosing FDE
hashes. [Replay](replay.py) invokes rust-lld twice with no linker script,
addresses, length directives or padding input. The compiler object order
is a hypothesis derived from the earlier accessors. LLD assigns all seven
offsets and both gaps. Swapping the first two inputs changes bytes 16, 24,
56 and 64. Flipping bit zero in each individual byte fails equality in
all 2,848 trials. Each witness is decoded from the enclosing FDE start
and its signed field checked against the linked placement. Earlier packets
supply the source-to-code associations. HELD names a reconstructed variable,
and the observations do not establish private source spellings or a unique
input order. Only the .tdata contents are linked. The isolated ELF's TLS
memory size and alignment differ from the node's because it has no .tbss.

[Candidate registration](candidate.json) contains nine nonoverlapping
data windows referencing [the linked output](tdata.bin). Each alignment
gap is allocated to the dependency whose alignment accounts for it. The
candidate is an input for integration. It changes no registry or gate by
itself and should replace any overlapping registration, never add a second
copy of jemalloc.

Later main registers the seven symbols from an independent build in
[RE-001-i11363-tdata-complete](../RE-001-i11363-tdata-complete/README.md).
No window of candidate.json is registered, since each symbol row would
overlap that shard. The 14 alignment bytes stay without a data window there.
The single link that places all seven symbols and both gaps, and the packing
below, are what this packet adds.

## Zero-fill ownership hypothesis

The target's .tbss at VA 0x63f36c0 is SHT_NOBITS. It has **zero file bytes**.
[The placement test](tbss.py) packs 21 [Rust STT_TLS extents](tbss-inputs.json)
and 11 [RocksDB input sections](../RE-002-node115-rocksdb-snappy-text-tail/README.md)
using their original sizes and alignments. A candidate order selected
using the accessors covers all 1,632 memory bytes. The Rust prefix spans
593 bytes plus seven bytes of alignment. The native tail spans 1,011 bytes
plus 21 bytes of alignment. [The ledger](tbss.json) gives every symbol,
size, alignment, preceding gap and instruction or field. It verifies one
decoded use per Rust offset, all 887 local RocksDB .tbss fields from the
prior image, and rejects each of 32 one-byte displacement shifts. Native
checks require the complete FDE to equal the previous linked body, including
the original GD-to-LE relaxation or resolved DTPOFF32 field.

A new association for the [unidentified lazy accessor](../RE-002-node115-std-env-process-probe/README.md)
is Chrono's time-zone cache. In the [Chrono Local::now region](../RE-002-node115-rust-chrono-zone-references/README.md),
the LEA at 0x16297bd selects LocalKey 0x6405998. Its R_X86_64_RELATIVE
addend is 0x162aed0. That accessor returns TP−1,584, checking the state at
TP−1,424. The 160-byte separation fits the 168-byte TZ_INFO storage in
Chrono 0.4.38. The same slot check separates [log4rs TID](../RE-008-node115-log4rs-tid-init/README.md)
from [log-mdc MDC](../RE-002-node115-dep-vendored-crates-log-mdc-proof/README.md)
at 0x64945f8 and 0x6494600. The [ABCI depth](../RE-009-node115-abci-execution-edges/README.md)
and [flag](../RE-002-node115-abci-apply-flag-key/README.md) use the existing
independent Rust probes. TID is a separate usize layout probe with the
published initializer. The candidate includes only Tokio CURRENT_PARKER
from the two Tokio .tbss symbols in the probe. No target operand is
assigned to the extra task-local CURRENT. Some names, especially foldhash,
are inferred from the size, nearby operations and access context. This
packing tests consistency. It does not prove unique variable identities,
crate versions, live initialization or the exact link graph.

## Reproduce

Run at the repository root with Rust 1.95.0 and its bundled rust-lld,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. The [offline log](offline.log)
records platform, tool versions and outputs. No captured code or probe
executable was run. Static replay uses temporary files for the two links
and swapped-input control.

```sh
p=research/work-items/RE-002-i11363-pair23-B-thread-locals
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
python3 -B "$p/tbss.py"
```

To regenerate input sections on the measured Darwin arm64 toolchain, use
the x86_64-unknown-linux-gnu target, GNU objcopy 2.47.20260726, Apple Clang
21.0.0 and local Cargo cache. [Rebuild](rebuild.py) uses locked release
harnesses with LTO off for Tokio 1.53.1 and tracing-core 0.1.34, the
[existing Rust lock probe](../RE-001-node115-held-identity/source.rs),
the published Rust sysroot and the retained w16 tsd.o. For RocksDB it
extracts just the namespace header, enum and initializer from the pinned
librocksdb-sys 0.11.0+8.1.1 archive and compiles that declaration. This
avoids requiring unrelated Linux C++ library headers. Objcopy retains only
the .tdata input sections after checking they have no relocations. The
second independent extraction reproduced all six retained inputs. The
[zero-fill probes](tbss_inputs.py) use separately selected local archives,
existing lockfiles and the available Rust sysroot. Their second run reused
Cargo artifacts and recompiled the direct Rust probes. Source archives,
probe versions, flags and lock paths are explicit in the scripts.

```sh
out=$(mktemp -d work/i11363-tls.XXXXXX)
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
python3 -B "$p/rebuild.py" "$out/init" "$cache/librocksdb-sys-0.11.0+8.1.1.crate"
python3 -B "$p/tbss_inputs.py" "$out/zero" --build "$cache"
```

Retained input sections and the resulting data preserve the upstream terms
for [Rust](../RE-002-node115-std-census/rust-LICENSE-MIT),
[Tokio](../RE-002-node115-tokio-runtime-link/TOKIO-LICENSE),
[tracing-core](../RE-002-node115-tracing-subscriber-link/TRACING-LICENSE),
[RocksDB](../RE-002-node115-rocksdb-snappy-text-tail/ROCKSDB-LICENSE)
and [jemalloc](../RE-001-i11363-w16-jemalloc-tls-initializer/COPYING.jemalloc).
RocksDB's declaration comes from Facebook's monitoring/perf_level.cc and
include/rocksdb/perf_level.h, copyright 2011-present Facebook, Inc.
Only the declaration and its type were used for that object.

No #115 gate is requested. The next check is to compare the placements
again in a complete link with the recovered crate graph and native inputs.
