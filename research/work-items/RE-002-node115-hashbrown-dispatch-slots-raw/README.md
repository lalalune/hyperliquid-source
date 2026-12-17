# RE-002. HTTP body, anyhow and log4rs dispatch methods

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
thinlto_sv1 harness pins anyhow 1.0.86, http-body 0.4.6, axum-core
0.3.4 and log4rs 1.3.0. A compile-only [probe](rows.rs) emits
MapErr and Debug tables for comparison with #115 alongside the
original axum-core and log4rs compiler objects.

| Compatible compiler method | Slot | FDEs | Bytes total |
| --- | ---: | ---: | ---: |
| MapErr Empty Bytes poll_data, poll_trailers, is_end_stream | 24, 32, 40 | 6 | 50 |
| MapErr Full Bytes poll_trailers, is_end_stream | 32, 40 | 2 | 19 |
| MapErr String poll_trailers, is_end_stream, size_hint | 32, 40, 48 | 3 | 43 |
| core drop_in_place for anyhow Error | 0 | 14 | 112 |
| log4rs ThresholdFilter filter | 32 | 1 | 10 |

All 26 nonoverlapping .text FDEs match the complete compiler STT_FUNC
sections, 234/234 [bytes](bodies.bin) with zero relocations. These are
compatible method families. The original source types and dependency
versions remain unknown. No global gate changes.

The [replay](rebuild.py) checks every same-size FDE for the raw method
bytes, then follows relative relocations in .data.rel.ro. It requires
receiver size and alignment, presence or absence of drop glue, and
every neighboring method in the compiler table. This matters for the
two three-byte is_end_stream methods, which share their bytes with
unrelated functions. Both occur at offset 40 in the two complete Empty
tables at 0x63f8208 and 0x6430558. The other Body tables start at
0x63f8240 and 0x6430520. The freshly probed Full table fails because
its poll_data matches only 38/53 bytes. The retained axum-core build
matches all five methods of that table.

For neighbors only, [records](records.json) include raw offsets and
comparisons outside the compiler's four-byte relocation fields. The
218-byte String poll_data has 186 raw matches, with 32 unresolved
bytes. The drop of anyhow Error pairs with the same registered
nine-byte Debug witness at 0x1457040 and GOT slot 0x64dfc18 in all
22 tables. Eight previously registered drops stay excluded.
ThresholdFilter has a 177-byte Debug neighbor at 0x15b4820 with
153 matches and 24 unresolved bytes. No neighbor receives credit
from these comparisons.

The replay preserves 18 earlier Wave 20 no-tier rejections and 98
failed table candidates. Changing any of the 1,872 individual bits
or adding or deleting a byte in each method fails equality. The two
[offline runs](offline.log) used independent release roots. Neither
the probe executables nor the captured node were run.

## Offline reproduction

Use Rust 1.95.0, Python 3.14 and pyelftools 0.33 on Linux x86-64.
Repeat with a fresh output directory for each build.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-dispatch-slots-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
mkdir -p work
build=$(mktemp -d "$PWD/work/dispatch-slots-raw.XXXXXXXX")
CARGO_TARGET_DIR="$build/target" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$d/rebuild.py" "$build/target" "$build/probe"
```
