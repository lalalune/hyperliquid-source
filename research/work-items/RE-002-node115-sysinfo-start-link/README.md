# RE-002 · Linux CPU methods from sysinfo 0.29.11

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[Ten whole FDEs](linked-code.bin) reproduce all 20,589 bytes. Before
linkage 19,422 bytes matched. Six upgrades retain the original IDs,
source-section hashes and extents, including 14,525 bytes for CPU refresh,
3,867 for its function adapter and both processor identification parsers.
Four new rust-core windows contribute 875 bytes. These are the assertion
shim at 0x5cae530, character search at 0x5cae570 and drop glue at
0x5caf850 and 0x5caf9a0. The matched generic types can have other
layout-equivalent instantiations.

The [compiled probe](probe/src/main.rs) retains eleven live text
sections in sysinfo CGU 00 plus a separate u8 assertion and Debug
formatter. All thirteen FDEs from 0x5cae400 through 0x5cb3710 exclusive
match. The three previously covered bodies are recorded separately.
The [aligned image](linked-text.bin) extends the previous
[Choice helper range](../RE-002-node115-subtle-helpers-link/README.md)
from 0x5caca20 through 0x5cb3710 exclusive. It checks the shared
304-byte formatter once in the combined image. All 27,888 bytes match,
including 382 bytes of linker padding across 47 FDEs. Reused code and
padding earn no new body credit.

## Placement and negative results

The [rebuild](rebuild.py) verifies the archive hash, [MIT notice](sysinfo-LICENSE)
and upstream commit `5d7a0e3d7e4404c67ee780f0101a99eb4a3bedae`.
Unused sections from the larger probe, including strings for discarded
methods, are excluded. The surviving 141 literal sections form one
unique run beginning with ParseIntError and ending with Ampere.
That run locates the [750-entry CPU switch and four name displacements](linked-jump.bin).
An aligned length array and a separate RELATIVE pointer table identify
the Apple names, including two 16-byte merged words. The earlier
OpenSSL probe establishes the merged 8-byte region for excluding
duplicate word fragments.

A pointer to the 304-byte Debug implementation anchors three adjacent
vtables and fourteen source locations. The path, length, line and
column checks include cpu.rs and utils.rs in the licensed archive.
Generic helper copies are selected by their source order and the
sysinfo range ending at the neighboring File::open pair. The external
read_to_string helper is identified only for linkage by the sole SV1
source shape with 268 fixed bytes and six four-byte relocations and
its one GOT slot. There is no new credit for this helper.

The [report](linked-comparison.json) retains all 335 individual field
shifts in newly matched functions, 15 more in previously covered code,
511 alternate placements and 754 switch mutations. All disagree.
Compiler relocation fields are skipped only to discover candidates.
Final FDEs, switches and contiguous text use unmasked byte comparisons.
Target instruction operands do not supply source fields. Neither the
node nor probe was executed. This packet does not establish the
complete crate, the original release graph or whole ELF identity.

## Offline reproduction

Use the Rust 1.95.0 x86_64-unknown-linux-gnu toolchain and sysroot,
LLD, GNU as, Python 3.14 with pyelftools 0.33 and the cached locked
crates. The probe lock comes from the SV1 Cargo.lock reduced with
`cargo +1.95.0 metadata --offline --format-version 1 --filter-platform x86_64-unknown-linux-gnu --manifest-path "$p/probe/Cargo.toml"`.
The [offline log](offline.log) records separate target directories
and the probes' final builds, with the local project paths replaced
by `(probe)`. The [constant formatter proof](../RE-002-node115-const-codecs-link/README.md)
describes the shared dependencies. From the repository root run

```sh
p=research/work-items/RE-002-node115-sysinfo-start-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show e1cf3043beafed90ffe62bb7c58b364054d95124:research/byte-windows.json > "$d/latest.json"
git show 32f4fba63df0576770c65bddd4a35dd7a41feae8:research/byte-windows.json > "$d/snapshot.json"
for name in tokio-runtime rayon std-assert std-formatters std-float const-codecs sysinfo-start
do
  bash "research/work-items/RE-002-node115-$name-link/compile.sh"
done
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
