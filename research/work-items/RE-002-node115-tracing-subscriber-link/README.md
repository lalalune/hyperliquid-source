# RE-002 · tracing-core subscriber methods in Linux node 115

The [offline replay](offline.log) reproduces **26 complete .text FDEs,
977 bytes** in foundation. The input is Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All comparisons are static with no masked bytes. The node was never run.

The [probe](probe/src/main.rs) builds tracing-core 0.1.34 with Rust
1.95.0 ThinLTO, checked arithmetic and tikv-jemallocator 0.6.0. This is an
isolated comparison fixture. The [tracing-core](TRACING-LICENSE) and
[Rust](RUST-LICENSE-MIT) terms are preserved. All body bytes and fields
are extracted from this build. The verifier retains codegen unit, source
section, symbol, target FDE, field placements and hashes in
linked-comparison.json. Printed symbols omit codegen disambiguators.

## Version and placement

The two source location records are important version evidence.
The earlier [sv1](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml)
0.1.36 [control](location-control.log) emits callsite.rs 443:13 and dispatcher.rs
870:38. The unique adjacent target records instead point to the vendored
tracing-core paths at **444:13 and 872:38**. The hash-pinned 0.1.34
archive independently reproduces both positions from its assert_ne!
and `default.borrow()` calls. Both positions agree with the fresh 0.1.34
object before mapping file lengths to the observed vendor prefix.
These bytes are consistent with the 0.1.34 source layout. Other releases
or a fork with the same coordinates remain possible.

The verifier derives the following placements before raw comparison.

* A unique 368-byte RELRO group includes the two checked locations, three
  formatting vtables, the NoSubscriber table and its Dispatch, followed
  by the std writer error and location. Its 16 method pointers independently
  check the subscriber methods, including the repeated return stubs.
  Source codegen order and alignment place the intervening fields and
  writer functions. Short identical method bodies cannot identify types
  by themselves. Three one-byte return methods and the shared references
  have distinct source section and vtable positions.
* Source assertions use two reference Debug tables forwarding to a single
  155-byte formatter. The earlier [URL verifier](../RE-002-node115-url-text-link/README.md)
  supplies the two independent numeral witnesses for its lowercase alphabet
  and hexadecimal prefix. Source order places the Weak and Arc destructors.
  Rebuilder's drop implementation is Rust core glue instantiated by
  tracing-core. We preserve its former vendor ID.
* Two independent post-LTO std drop implementations each reference the
  panic counter, syscall and the slow path. The slow path has one candidate
  among GOT-reachable full FDEs outside its TLS field. Of 23 BSS-referencing
  GOT candidates only one satisfies all three full drop FDEs. The selected
  counter is independently reused by the Rebuilder drop. The std abort
  wrapper likewise has only one linked pair among five GOT-reachable
  wrappers and two possible callees, using the imported abort GOT slot.
  Other helpers use the authenticated jemalloc, import and sysroot bindings.
* The source operand fields use `S + A - P`. No instruction operands are
  read from the node to determine destinations. Every linked field is
  shifted separately by one in a negative control. For each method without
  fields a one-bit change must fail. The 26 records retain 28 field checks
  and 16 corruption checks. Five more controls cover an already registered
  std::io::Error drop at 0x5d00880.

## Scope

Against registry `7f3e2974cc08230c6aeda35d3b9e5f7513f27092`, 22 new
windows cover 477 bytes. Four upgrades cover 500 bytes. Upgrades retain
their prior IDs and length after full-boundary checks. The independently
repeated 206-byte drop is excluded from the compact code file.
The 17 consecutive functions at `[0x5d006c0,0x5d00970)` reproduce
530 code bytes plus 158 bytes of rust-lld alignment. Their 688-byte
image has SHA-256 `ee185d4aca4617f4458566f421a0da36a5d073bb22f9eb574ba342582eff2011`.

NoSubscriber downcast_raw at 0x5d006a0 has the matching non-field
shape and vtable slot. Its compiler-generated TypeId is absent in the
node's read-only data, so the verifier excludes it. The dispatcher TLS
relocations, DefaultCallsite registry storage, other neighboring methods
and whole-node equivalence remain open. These records establish no
first-party progress.

## Replay

Use Python 3.14, pyelftools 0.33, GNU as and Rust 1.95.0 from the
checkout root. The archive is the published 0.1.34 crate with SHA-256
`b9d12581f227e93f094d3af2ae690a574abb8a2b9b7a96e7cfe9647b2b617678`.

```sh
p=research/work-items/RE-002-node115-tracing-subscriber-link
d="$(mktemp -d)"
git show 7f3e2974cc08230c6aeda35d3b9e5f7513f27092:research/byte-windows.json > "$d/base.json"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=6
sh "$p/compile.sh"
python3 -B "$p/rebuild.py" --registry "$d/base.json" --target-dir "$CARGO_TARGET_DIR" \
    --crate ~/.cargo/registry/cache/*/tracing-core-0.1.34.crate
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use a fresh target directory and a cache containing the archives pinned
in the retained Cargo.lock. The build uses offline and locked mode. The
verifier compares the committed results and defaults to read-only mode.
Add `--output-dir` with a separate existing directory to write another copy.
