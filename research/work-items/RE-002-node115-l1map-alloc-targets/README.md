# Node #115 L1Map callees in Rust alloc

Foundation issue #3906, RE-001 / RE-002. Target Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [linked operand inventory](../RE-001-node115-l1map-linked-operands/README.md)
records 110 local helper references to 105 distinct FDE starts. The original
map harness produces one equal-length helper match. Its other 109 references
have different source and target extents. This packet asks whether a separate
licensed Rust sysroot build reproduces those actual destinations.

## Results

| Callee comparison at the 105 destinations | Count |
| --- | ---: |
| Existing main registry comparison reproduced from its pinned bytes and relocations | 22 |
| Additional complete callee comparisons on main | 14 |
| Still unmatched by either source | 69 |

The 36 distinct destinations with a comparison account for 37 of the 110
local references. The 69 outstanding entries and the originating instruction
fields are retained in [comparisons.json](comparisons.json). Five of the 22
previously registered destinations also match the new build.

The separate cg16 ThinLTO build emits 15,006 distinct eligible templates.
Among the 14 new main entries, 12 are `VecDeque::insert_mut`, one is
`VacantEntry::insert_entry`, and one is `VecDeque::wrap_copy`. The
complete target FDEs cover 4,158 bytes. Of these, 3,846 bytes agree raw;
348 bytes fall in 87 four-byte relocation fields. All 3,810 bytes outside
those fields agree. The eight distinct source bodies occupy 2,592 bytes in
[bodies.bin](bodies.bin). Each entry also rejects a one-byte change outside
the recorded relocations and a candidate start shifted by one byte. An
earlier root-harness extent difference remains a valid counterexample for
that particular compilation. Matching a separately built template does not
establish the original Rust type parameters, a unique source monomorphization,
or transitive helper identity.

## Source and credit

All 14 body digests and target extents appear in the pinned Wave 20
[registry on develop](https://github.com/lalalune/hyperliquid-source/blob/833b493967f876b421e362e56afa7b071d538fcb/research/byte-windows.json).
Those earlier findings retain their canonical IDs. This submission establishes
which actual L1Map call instructions reach them, verifies the prior 22
comparisons, and admits only the 14 newly qualified main entries. The
`wrap_copy` entry was registered under the unattributed-b packet on develop;
the sysroot build reproduces the same source bytes. All 14 are dependency
windows. First-party Foundation remains at 276 selected windows and the full
identity gate stays open.

The [source harness and licenses](https://github.com/lalalune/hyperliquid-source/tree/833b493967f876b421e362e56afa7b071d538fcb/research/work-items/RE-002-node115-wave20-sysroot-mono-census)
are preserved at their original Git revision. Rustc 1.95.0
(`59807616e1fa2540724bfbac14d7976d7e4a3860`) supplies the MIT/Apache-2.0
Rust sysroot. The offline Cargo build uses its existing locked allocator and
build dependencies. The comparison reads the post-ThinLTO relocatable
objects. The captured node and newly linked harness executable are never run.

## Reproduce

From the repository root, fetch the pinned develop commit if it is absent in
a shallow clone. Use a fresh directory for the two build outputs. The pinned
harness build requires the packages in its Cargo.lock in the local Cargo
cache and targets x86_64-unknown-linux-gnu.

```sh
set -e
rev=833b493967f876b421e362e56afa7b071d538fcb
base=90c753312bc03b9c2cc6c35598a0ba597332a463
packet=research/work-items/RE-002-node115-l1map-alloc-targets
donor=research/work-items/RE-002-node115-wave20-sysroot-mono-census
scratch=$(mktemp -d "$PWD/work/l1map-alloc.XXXXXXXX")
git cat-file -e "$base^{commit}"
git archive -o "$scratch/source.tar" "$rev" "$donor"
tar -xf "$scratch/source.tar" -C "$scratch"
(cd "$scratch/$donor" && sha256sum -c MANIFEST.sha256)
sh "$scratch/$donor/harness/build.sh" 16 "$scratch/build"
deps="$scratch/build/cg16/x86_64-unknown-linux-gnu/release/deps"
python3 "$packet/compare.py" "$scratch/$donor" "$deps" "$scratch/output"
cmp "$packet/comparisons.json" "$scratch/output/comparisons.json"
cmp "$packet/bodies.bin" "$scratch/output/bodies.bin"
```

The base revision fixes the historical set of previously registered windows.
The check authenticates the target, reads actual FDE extents, checks every
previously registered source and target digest it uses, and reads relocation
fields from the new source objects. It preserves every missing destination.
