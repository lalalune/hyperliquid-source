# RE-002 #3929 · axum-core response boxing in Linux x86-64 node #115

Target `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation / vendored-crates. Initial analysis revision ac7137e7e36c2a28c2816aa10296253ba150bc97.
All target addresses are ELF virtual addresses before load bias.

## What installs the String body dispatch table?

The #115 caller at 0x2e3dfe7 (FDE start 0x2e3cb60) passes adjacent stack
regions at rsp+0x4b8 and rsp+0x540 to 0x2a5ec30..0x2a5ed25, a 245-byte
FDE. The callee negates the word at input+112 and branches on overflow to
a call through 0x64df830 with the body.rs 32:15 location. Otherwise it
requests 24 bytes, checks for null, moves three words into the allocation
and copies the 112-byte prefix. The output ends with the allocation pointer
and table 0x6430520 at offsets 112 and 120. The caller's input/output
spacing is exactly 136 bytes. The verifier reads the PC-relative start and
extent from .eh_frame at indexed FDE addresses and checks direct branch
destinations inside the boxing function and its compiled counterpart.

The independent probe maps http 0.2.12 Response<String> through axum-core
0.3.4 boxed (MIT, http-body 0.4.6, bytes 1.11.1). Its linked guard uses
the same source coordinate. This supports a failed type downcast followed
by unwrapping the original body and boxing MapErr<String, ...>. The
overflow check selects the Option niche. The original source expression,
private endpoint and type names remain inferred.

From first prefix load through the move of the return pointer,
0x2a5ec78..0x2a5ecc7 vs probe+0x45..+0x94 matches 75/79 bytes raw.
Only the RIP displacement at slice offset 68 differs. Following both LEAs
and R_X86_64_RELATIVE entries recovers size 24, alignment 8, drop and four
methods. The compiler drop symbol explicitly names String and axum_core.
The drop and poll_data bodies have zero residual differences outside
paired disp32/direct call fields (offsets in offline.log). The other three
are raw equal. The linked poll_data raw score of 187/218 versus the
[earlier object](../RE-002-node115-hashbrown-string-body-qualified/)
186/218 reflects one equal byte inside the eight address fields. These
dispatch bodies already have catalogue entries. This adds their producer
and incoming edge to the [table evidence](../RE-002-node115-hashbrown-dispatch-slots-raw/).

## Source discrimination and limits

[Inventory](../RE-002-node115-vendor-inventory/inventory.json) gives two
paths and [build provenance](../RE-002-build-provenance/provenance-115.json)
has a null version. Six relocated records yield 14 LEAs in four focused
FDEs. The 478 and 946 byte ranges agree with the 1,424 bytes in
[wave 1](../RE-002-i3929-http-crypto-vendor-wave1/README.md). The 4,016
byte range also has a catalogue entry. The probe lock derives from that
wave's harness. The alternate release checksum comes from Wave 20 A
thinlto_sv2. At the six coordinates, 0.3.4 has unwrap, the collection
body opening brace, the capacity addition's first term and three async
extractor opening braces. 0.5.6 retains only unwrap at the same position.
This discriminates these candidates only. A local fork, other releases,
features, allocator choice and original lock and flags remain open.

No full-window registration proposed. The release library object with
default allocator measured 254 bytes, linked ThinLTO with system allocator
235, and ThinLTO with tikv-jemallocator 0.6.0 measured 240 (also 240 via
axum 0.6.20 IntoResponse). Only the direct jemallocator lane is retained
for replay. #115 spills a vector to stack where the probe uses r13.
Failure block order, frame teardown and cleanup differ. Resolved addresses
in the log do not establish helper equivalence. Next compare the allocator,
Parts destructor and unwind edges under the original codegen partition.
No gate, whole-ELF or additional byte credit.

## Evidence

Static only. Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc
1.95.0 (59807616e), Cargo 1.95.0, Linux AMD64. From repository root
with the #115 FDE index, cache public inputs once if absent.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-axum-core-proof
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
for v in 0.3.4 0.5.6; do
  curl -fsSL "https://static.crates.io/crates/axum-core/axum-core-$v.crate" -o "work/$v.crate"
done
```

Offline replay checks both archive hashes, pins the ELF before parsing,
and changes the output pointer store displacement at FDE offset 0x88 in
memory after authentication. The copy comparison must reject it.

```sh
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 build --manifest-path "$p/Cargo.toml" --locked --offline --release -j2 --target-dir work/test/target
python3 "$p/verify.py" work/test/target/release/axprobe >work/axum-check.log
diff -u "$p/offline.log" work/axum-check.log
```

Linked probe addresses may vary with build paths. The verifier resolves
them through symbols and relocations. No captured code runs.
