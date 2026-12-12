# RE-002 · Two Choice helpers, Linux x86-64 node #115

SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static offline comparison only. The independently written probe instantiates the generic subtle 2.6.1 helper. The other helper comes from the subtle-ng 2.5.0 rlib. Both source archives match the SV1 lock checksums and include their BSD-3-Clause notices here. Upstream commits and archive hashes are in `linked-comparison.json`.

Both named `black_box` sections have zero relocations and the same 11 bytes. An exhaustive comparison against complete .text FDEs finds exactly two copies. The bytes support both alias assignments. Seven named references from the separate P-256 packet use the unique .got slot 0x64e0bb0 for subtle at 0x168be60. Four references from the curve25519 packet independently use 0x64e2008 for subtle-ng at 0x5cae3f0. Each of those eleven full caller comparisons fails if the two slots are exchanged for that field. These roles depend on the public-source caller attribution. No target operands enter either helper. The report preserves both possible compiler names on each body, the slot map, source references, XOR-first-byte and one-byte-shift controls. There are no masks.

Both disjoint foundation / vendored-crates windows are additions relative to 32f4fba6, 22 bytes total. The concatenated code file holds these additions only. The alignment check reuses 272 prior complete source bodies, including three previously reconstructed AnyArg and Display rows and the quicksort range. It regenerates the linker padding and checks the entire result against the target.

| Half-open span | FDEs | Padding | Bytes |
| --- | ---: | ---: | ---: |
| 0x1675ff0..0x16912f0 | 239 | 1,825 | 111,360 |
| 0x5caca20..0x5cae530 | 35 | 286 | 6,928 |

The aligned images in `linked-text.bin` include the two additions. Previously covered bytes and padding earn no additional body credit. Neither this observation nor a shared helper body identifies an original complete Cargo graph, build environment, either crate in full or the whole ELF.

## Offline reproduction

Use Rust 1.95.0 for x86_64-unknown-linux-gnu, GNU ar, LLD, Python 3.14 with pyelftools 0.33 and the Cargo cache containing the two pinned crates. The probe lock was reduced from `RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock` via `cargo +1.95.0 metadata --offline --format-version 1 --manifest-path "$p/probe/Cargo.toml"`. For a locked replay from the repository root run

```sh
p=research/work-items/RE-002-node115-subtle-helpers-link
d="$(mktemp -d)"
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 32f4fba63df0576770c65bddd4a35dd7a41feae8:research/byte-windows.json > "$d/snapshot.json"
CARGO_BUILD_JOBS=1 cargo +1.95.0 build --offline --locked --release --manifest-path "$p/probe/Cargo.toml" --target x86_64-unknown-linux-gnu --target-dir "$d/build"
python3 -B "$p/rebuild.py" --subtle-dir "$d/build/x86_64-unknown-linux-gnu/release/deps" --cache "$cache" --snapshot "$d/snapshot.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two independent build directories gave the hashes in `offline.log`. The probe path is replaced with `(probe)` in the build log. No captured executable ran.
