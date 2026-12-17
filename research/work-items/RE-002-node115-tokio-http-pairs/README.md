# RE-002 #3929 · HTTP response cleanup candidates

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The earlier [component audit](../RE-001-node115-foundation-fde-twins/rule-h-component-before.json)
retired 18 aliases of the 128-byte function at `0x174f040`. This check leaves all 18 retired
IDs and the original owner untouched. Sixteen fresh comparisons use sixteen distinct
compiler sections identified by the object SHA-256 and section name. Each new section
covers a full #115 FDE. No component caller or original compilation unit is inferred.

## Results

The sixteen original unlinked Rust sections match 1,425 of 2,048 byte positions.
All 1,408 non-relocation bytes match. The ten 4-byte fields per function remain
unresolved, including coincidences among zero bytes. The independently linked probes
match 1,559 positions. No complete function is byte-identical. No operand from the
node enters a source section or linker command.

* Thirteen `http::Response<hyper::Body>` candidates have 694-byte payload cleanups.
  The four-way jump table agrees in relative branch offsets. A 326-byte HeaderMap
  helper at `0x16ddbb0` contains a second unwind call. The cold profile reproduces
  it for wrapper `0x16dfb00`. The other twelve use 318-byte HeaderMap helpers.
* Three `http::Response<h2::RecvStream>` candidates at `0x15bf880`, `0x1733940`
  and `0x2abe590` call 108-byte cleanup functions with 81-byte FlowControl cleanup
  edges. The wrapper's literal bytes alone cannot distinguish them from Hyper Body.
* For each wrapper, the LLD map, Rust symbol and RELA fields identify the local
  HeaderMap, RawTable, sdallocx, payload, Extensions and panic functions. HeaderMap,
  payload and Extensions occur in the same object as the wrapper. Check the actual
  128-byte linked wrapper and each helper against its compiler section. Check those
  sections independently against the corresponding #115 FDE. Repeated callee edges,
  GOT slots, the panic message and the named unwind import must agree. The C allocator
  has two MOV-to-LEA and one TLS IE-to-LE relaxation validated by `byte_progress`.
  These are helper checks only. No helper credit is requested.
* The pairing uses direct helper sizes, then the fewest differing MPSC and oneshot
  extents one level deeper, nearest MPSC extent, profile order and increasing local
  address. This is a reproducible allocation of independent compiler sections.
  Alternative pairings exist. The original copy assignment remains unknown.
* At `0x16bac00`, `0x16cf540` and `0x1733cf0` the payload calls a 1,516-byte
  MPSC destructor one level deeper, versus 1,357 bytes locally. The same destructor
  is 1,750 bytes locally for `0x16dfb00`. The records retain these mismatches.
  No transitive equivalence or complete dependency graph is claimed.
* Withhold `0x15dfb80` and `0x2e89d20` despite matching wrapper literals. Their
  direct payloads have lengths 651 and 526. The latter has a [separate compiler
  candidate](../RE-002-node115-tokio-hyper-body-wake/) outside this link.
  Flipping each wrapper literal and independently dropping each recorded field
  rejects all 1,568 negative controls.

## Offline replay

Use Python 3 with pyelftools 0.33 and Capstone 5.0.7, GNU objdump, rustc 1.95.0,
the cached crates and the Ubuntu 24.04 GCC 13.3.0-6ubuntu2~24.04.1 toolchain
with binutils 2.42. Set `u` to that toolchain's bin directory. Use two unused
target directories. This compiles and statically parses ELF files only.

```sh
packet=research/work-items/RE-002-node115-tokio-http-pairs
(cd "$packet" && sha256sum -c MANIFEST.sha256)
export CC="$u/gcc" CXX="$u/g++" AR="$u/ar" RANLIB="$u/ranlib"
for root in work/http-pairs-a work/http-pairs-b; do
    python3 -B "$packet/compare.py" --target-dir "$root" --build
done
```

The pinned [Hyper probe](../RE-002-i3929-hyper-fork-tracing-log-census/harness)
uses the [bounded-send lock](../RE-002-node115-tokio-bounded-send/Cargo.lock),
Hyper 0.14.16 with stream, H2 0.3.26, Tokio 1.53.1 and tikv-jemallocator 0.6.0
with profiling and stats. All profiles use ThinLTO and 256 H2 codegen units.
Normal uses 64 Hyper and binary units, wide uses 256 each including the probe
library, cold uses 64 Hyper units and three binary units with the LLVM cold
callsite threshold set to 60. The original build flags remain unknown.

The two isolated roots reproduced the same `bodies.bin`, `records.json`,
`local.json` and [offline log](offline.log). Omit `--build` and use
`--strict-local` to require the exact retained ELF and object metadata as well.
By default the probe checks every new local link against its own objects, pins
the retained metadata and requires the source bytes and stable target comparisons
to reproduce. The retained C objects include build-specific debug information.
Their full file hashes were
`d27c2213eaafc3e81b9538ee3f4a8f7a8bbb3c7ee678866c2a14e5055b969286` and
`aaab5de0f799c18d61b3ca3d0663f06d2bb4341e2084755c6b2a1abb9781a872`.
The C text hash, section name and RELA fields agree.
