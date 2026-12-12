# RE-002 · Tracing callsite and thread-local dispatch on node 115

The Linux x86-64 node 115 target is bound to SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Three complete FDEs totaling **1,129 bytes** now compare exactly after
linking tracing-core 0.1.34 with Rust 1.95.0. Each row upgrades a
pre-existing relocation-qualified window. There is no new denominator.

| Start | Bytes | Implementation | Prior ID |
| --- | ---: | --- | --- |
| 0x5d000d0 | 236 | DefaultCallsite::register | node115-thinlto-5d000d0 |
| 0x5d00300 | 445 | get_default for callsite registration | node115-rust-tls-rt-vendored-crates-5d00300 |
| 0x5d004c0 | 448 | get_default for event dispatch | node115-rust-tls-rt-vendored-crates-5d004c0 |

The [subscriber proof](../RE-002-node115-tracing-subscriber-link/README.md)
supplies the other ten bodies. Relinking these 13 methods in sequence
reproduces every byte of `[0x5cfff60,0x5d006a0)`, including 74 linker
padding bytes. The 1,856-byte image has SHA-256
`77950f89cd4c34ec255539e22f03aee032e9be723b95edb4da6dcbe8bcf46816`.
The NoSubscriber downcast method at 0x5d006a0 remains open because the
probe TypeId does not occur in target .rodata.

## Independent source and linkage

The earlier ThinLTO and TLS censuses labeled the three unlinked templates
as tracing-core 0.1.36. The exact same section hashes occur in a locked
0.1.34 build whose subscriber and panic locations match the observed
source coordinates. The subscriber fixture emits two 445-byte generic
instances. Only the callsite specialization has the required shape.
[Event::dispatch](event.rs) forces the separate 448-byte instance via the
same immutable 0.1.34 rlib. Its direct relocation names the precise
specialization. The 38-byte Event::dispatch wrapper has no independent
FDE match. Version and symbol uniqueness are not established by this
result. The original [tracing-core license](../RE-002-node115-tracing-subscriber-link/TRACING-LICENSE)
and upstream Rust MIT or Apache-2.0 terms apply.

* The [verifier](rebuild.py) independently places the NONE object,
  NoSubscriber pointer, vtable and both source locations from the prior
  subscriber evidence. Exactly one 24-byte object in .data has matching
  RELATIVE pointers for GLOBAL_DISPATCH. Within the nearby GOT entries,
  two adjacent 8-byte BSS objects in source order give GLOBAL_INIT and
  SCOPED_COUNT. Allocating the preceding aligned 16-byte local CALLSITES
  section gives 0x65000b0. This is a tested section-order inference.
  All uses of each inferred address must agree.
* The thread-state initializer is unique at offset 160 of .tdata. PT_TLS
  contains 2,848 initialized bytes, 4,480 bytes in memory and alignment
  16. GNU as carries the two original TLSGD and PLT32 fields through
  a small link containing the original source instruction pair and
  initializer at that offset. Rust's rust-lld relaxes the pair to
  local-exec with thread-pointer offset -4,320. Repeating the same link
  with the initializer eight bytes later produces a distinct sequence.
* The std thread-local destructor registration helper has a unique full
  source shape among GOT candidates. Its raw SHA-256 is checked against
  the known 255-byte helper. Relinking the BorrowError formatter and its
  panic function independently selects one of three alternative panic
  placements. The callsite assertion and unwind helpers come from the
  prior subscriber proof or the import table.
* All comparisons include every final byte without masks. Shifting each
  of 37 ordinary relocation destinations by one, and independently
  shifting each of the two TLS pairs, produced 39 failing controls.
  [The report](linked-comparison.json) retains their hashes, the source
  TLS pairs, linkage decisions, FDE identifiers and original body hashes.
  Neither the node nor the source probes were executed.

## Reproduction

Use the subscriber packet's cached archives, GNU as, pyelftools 0.33 and
Rust 1.95.0. Run from the repository root. The [offline log](offline.log)
records the event build and static comparison. The original Cargo
build log is [retained separately](../RE-002-node115-tracing-subscriber-link/offline.log).

```sh
p=research/work-items/RE-002-node115-tracing-dispatch-link
prior=research/work-items/RE-002-node115-tracing-subscriber-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 7f3e2974cc08230c6aeda35d3b9e5f7513f27092:research/byte-windows.json > "$d/base.json"
bash "$prior/compile.sh"
bash "$p/compile.sh" "$d/event"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --event-dir "$d/event" \
  --registry "$d/base.json" --crate "$cache/tracing-core-0.1.34.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The evidence covers the indicated code and state placements. It does not
establish the historical Cargo graph, concurrency behavior, the rest of
the crate or whole-ELF equivalence.
