# RE-002 · Signal registry table drops

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison of three 228-byte hashbrown drop functions at 0x5c67d00, 0x5cef9e0 and 0x5cf01a0. The [Wave 4 census](../RE-002-node115-thinlto-wave4-census/) has 665 matching bytes before relocation. The [linked archive](linked-code.bin) matches all 684 bytes without masks, a gain of 19. All six fields have independent placements. Each alternate tree or allocator fails. Advancing all destinations by eight changes six bytes.

## Source and independent witnesses

The [W2a harness](../RE-002-node115-thinlto-wave2-census/w2a/) uses published crates under their original licenses. Its tokio 1.44.2 object emits two identical compiler sections, the generic raw table drop and a monomorphization naming an i32 key and signal_hook_registry::Slot. The signal_hook_registry object also emits the same bytes for SignalData drop glue. The representative remains the original Wave 4 hashbrown symbol. This aliasing prevents a unique attribution of the machine code to one symbol or release.

Two outside 224-byte BTreeMap drop functions match the same compiler-fixed bytes at 0x5c68430 and 0x5cdf0d0. Each calls its own dying_next function twice. Both edges must agree with the separately [linked iterators](../RE-002-node115-location-order-link/) and the source section emitted in the corresponding unit. Select the nearer complete tree family and place the second reference through the named jemalloc deallocator. The [comparison](linked-comparison.json) retains all three source views and both tree candidates. No extra FDEs, helper bodies, trials or first-party code receive credit.

## Offline replay

Use the cached Rust 1.95.0 toolchain and crates, Python 3.11+, pyelftools 0.33 and Capstone 5.0.7. The default host OpenSSL headers gave three E0308 compile errors in the locked openssl crate. Both successful builds used the compatible cached Arch OpenSSL 3.6.5-1 package under separate scratch build directories. The two outputs agree. The build reports two warnings. No captured or harness executable was run.

```sh
set -e
r=research/work-items/RE-002-node115
p=$r-hashbrown-signal-link
mkdir -p work
tmp=$(mktemp -d "$PWD/work/hashbrown-signal.XXXXXXXX")
base=ad44ac2fb4e44a55188ce134e288f31c3870ca89
git show "$base:research/byte-windows.json" > "$tmp/registry.json"
git show "$base:$r-location-order-link/linked-comparison.json" > "$tmp/location.json"
archive=/var/cache/pacman/pkg/openssl-3.6.5-1-x86_64.pkg.tar.zst
echo "be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc  $archive" | sha256sum -c -
bsdtar -xf "$archive" -C "$tmp" usr/include usr/lib
target=x86_64-unknown-linux-gnu
OPENSSL_DIR="$tmp/usr" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked \
  --release --target "$target" --target-dir "$tmp/build" --manifest-path "$r-thinlto-wave2-census/w2a/Cargo.toml" -j 2
python3 -B "$p/rebuild.py" "$tmp/registry.json" "$tmp/location.json" "$tmp/build/$target/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
