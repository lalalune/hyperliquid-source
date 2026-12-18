# RE-002. Vec and VecDeque destructor layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Across 13 existing rust-alloc windows, the [new compiler
bodies](bodies.bin) agree directly on 1,586 of 1,682 bytes, up from
1,517. All 69 revisions are outside the original relocation fields.
The remaining 96 unequal bytes lie in 24 four-byte relocations.
There are zero new literal matches.

| Prior census | Compiler function | Bytes | Count |
| --- | --- | ---: | ---: |
| [First wave](../RE-002-i3929-harness-same-extent-census/) | Vec::drop | 84 | 3 |
| First wave | drop_in_place of Vec | 120 | 4 |
| First wave | drop_in_place of Vec | 128 | 3 |
| First wave | drop_in_place of VecDeque | 308 | 1 |
| [Wave 2](../RE-002-i3929-harness-same-extent-wave2/) | drop_in_place of Vec | 129 | 2 |

## Layout probes

[The Rust probe](probe.rs) retains actual compiler-generated destructors.
The 120-byte group agrees with a 56-byte element containing an optional
String after 24 bytes of padding. The 128-byte group has two layouts
using a vector of three or nine u64s per entry inside a 104-byte element.
The 129-byte group uses an optional vector of u64 pairs. The deque group
uses a String after 88 bytes of padding within a 136-byte element.
The three Vec::drop symbols omit their concrete type arguments. Padding
and public generic types model the observed drop offsets and strides.
Original payload names and source declarations remain unknown.

All eight profiles use the same Wave 20 A jemalloc dependency and vary
the number of codegen units and surrounding instantiations.
[Trials](trials.tsv) record all same-family searches by profile and
target, including unsuccessful builds and alternate qualifying symbols.
[Evidence](records.json) retains both previous comparisons and the
selected complete compiler symbols. Repeated bodies share a byte range
in the source pool. Reuse does not extend the native denominator.

Each selected STT_FUNC occupies a full executable section with zero
operands at all recorded R_X86_64_GOTPCREL fields. Every field refers
to `_rjem_sdallocx` in the compiler object and resolves to GOT
`0x64df4a0` in #115, whose relative relocation targets `0x635de30`.
The verifier checks that destination's full FDE hash. No target operand
enters the compiler output. The original masks are unchanged. Replay
mutates each source byte in isolation and redirects each native field
to check the limits of relocation-qualified comparison. No new window,
allocator version identification, or whole-node equivalence follows.

## Offline replay

Run on Linux x86-64 with Rust 1.95.0 and pyelftools 0.33. Use a fresh
build directory for each repeat. The [offline log](offline.log) records
the two compiler roots. The captured node and the probes stay unexecuted.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-vec-alloc-layouts
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/vec-alloc-layouts.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
