# RE-002. REVM opcode and bitvec compiler sections

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [rebuild](rebuild.py) compares six complete STT_FUNC sections
from the [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
thinlto_sv2 harness. The lock includes revm-interpreter 37.0.3 and
bitvec 1.1.1. Each compiler section has zero relocations. All 700
[binary bytes](bodies.bin) come directly from the compiler. Matching
uses no substitutions or masks. The independently determined [dispatch
tables](../RE-002-node115-revm-dup-link/) corroborate the results after
comparison. The evidence establishes the observed bytes and dispatch
slots without identifying the original dependency versions.

| Method | Bytes | Node #115 starts |
| --- | ---: | --- |
| LT | 98 | 0x4334b30, 0x546b380 |
| GT | 98 | 0x4334ac0, 0x546b310 |
| TIMESTAMP | 63 | 0x2b95970, 0x432dae0, 0x5ae5820 |
| POP | 22 | 0x2995df0, 0x4332240, 0x50b4bd0 |
| Domain::empty | 26 | 0x5bdf210 |
| Domain::spanning | 27 | 0x5bdf370 |

The [records](records.json) preserve all five tables' address digests,
the earlier no-tier controls and two excluded implementations. Every
table contains 256 RELATIVE entries resolving to FDE starts. Slots
0x10, 0x11, 0x42 and 0x50 corroborate the ten measured interpreter
bodies. The first two tables instead use the 101-byte LT at 0x2998720
and 110-byte GT at 0x29986b0. Both fail these compiler comparisons
and stay excluded. Two RIP-relative address loads at 0x5bdf6a3
and 0x5bdf6ae in a separate FDE corroborate the bitvec pair.
The interpreter methods retain EVM context, and the library pair
is attributed to foundation. Both sets are dependency-only.

All 5,600 individual bit edits and 24 extent changes fail. The earlier
Wave 20 census rejected 0x2995df0 and 0x2b95970 as below its admission
threshold for repeated bodies. The opcode slot cross-check applies
independently of size, and the previous results are unchanged.
No node or compiler probe execution is required.

## Offline proof

The [log](offline.log) records two separate sets of compiler outputs.
Use Rust 1.95.0 on Linux x86-64 with Python 3.14, pyelftools 0.33 and
Capstone 5.0.7. Repeat the commands in a fresh directory per run.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-revm-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
mkdir -p work
build=$(mktemp -d "$PWD/work/revm-raw.XXXXXXXX")
h=thinlto_sv2
CARGO_TARGET_DIR="$build/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/$h/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$d/rebuild.py" "$build"
```


## Registry note (audit, landing)

Main registered seven of these twelve FDE extents in `research/byte-windows/dep-vendored-crates-06.json` (Wave 14, 5331b798ae) before this packet landed: 0x2b95970, 0x432dae0, 0x4334ac0, 0x4334b30, 0x546b310, 0x546b380 and 0x5ae5820. To keep the registry free of overlaps, those seven `node115-revm-raw-*` entries (581 B) were dropped at merge. This packet registers the other five and adds no credit for the seven, which are already registered.
