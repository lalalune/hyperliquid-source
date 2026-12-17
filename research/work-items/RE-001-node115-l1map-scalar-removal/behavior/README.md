# RE-001 · #3906 · Scalar L1Map mutation and ordered output

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [removal comparison](../README.md) and
[insert location](../../RE-001-node115-loc-edge-4dd594e/README.md)
identify hot paths with 16-byte ring rows. Does the
[base implementation](../../../../src/node115-base/src/l1_map.rs)
produce the same old value, storage choice and row sequence across
these paths? This checks behavior without adding registry windows.

## Observations

[replay.py](replay.py) reads instructions from the digest-checked ELF as
data with the repository's x86 interpreter. Each of 256 fixtures runs
through insertion at 0x4dd5560 and both removals at 0x4ddd300 and
0x4ddda90. Each operation starts with fresh memory. Both removals agree
on every fixture, giving 512 distinct input cases by operation. The ELF
is never executed. The RDI argument names the map. Insertion takes the
key and value in RSI and RDX. Removal takes a key address in RSI.
Bit zero of RAX selects presence. Only a present result consumes RDX.

| Starting state and operation | Observed result |
| --- | --- |
| 31-row tree, insert a missing key | 32 rows in a ring |
| 32-row tree, insert a missing key | 33 rows in a tree |
| 32-row tree, remove a present key | 31 rows in a ring |
| 32-row tree, remove an absent key | 32 rows in a tree |
| 31-row tree, remove an absent key | 31 rows in a ring |
| 64-row ring, replace an existing value | 64 rows in a ring |
| 64-row ring, insert a missing key | 65 rows in a tree |

The comparison at 0x4dd5591 precedes the insert search. The checks at
0x4ddd33f and 0x4dddacf use the length after the tree call. The
comparison at 0x4dd56f5 combines the 64 threshold with a miss.
Testing count alone would miss the difference. Paired fixtures at 31,
32 and 33 start with the same logical rows in each representation.

The output comes from the target's consuming traversal. The two-span
collector 0x5b7a1a0 copies ring rows before sorting in its original
caller. For trees the harness builds the two cursors and count using
the layout at 0x4dd55c0..0x4dd561b. Collectors 0x5b86cf0 and
0x5ba66c0 call 0x51db960 and copy key and value lanes at +8 and +0x60.
The harness saves the return and representation before consuming
storage. Both Rust opt levels and the Cargo-linked driver agree with
the target sequence on every row. The Rust driver also checks each
remaining size hint, lookup and iterator exhaustion. These latter
assertions are Rust invariants. The comparison does not establish
identity of a borrowed iterator body in the node.

## Fixtures and exclusions

The ring header contains capacity, pointer, head and count. Tree
headers contain the high-bit niche, root, height and count. Empty,
leaf and four-leaf trees use parent links, keys at +8, values at
+0x60, parent index at +0xb8, length at +0xba and edges at +0xc0.
The 26- and 30-row layouts put a five-key leaf next to an eight-key
sibling. Ordinary balanced inputs missed the 0x4c9b700 path. The
[trace](trace.txt) now includes both redistribution directions,
merging, splitting, wrapped growth and both representation changes.
High-bit cases place zero, 2^63−1, 2^63 and 2^64−1 in a single map.

The replay checks all 26 FDE extents, instruction boundaries, six
relative slots and two imported symbols. Only successful allocation
(0x6355830), growth (0x635a7a0), sized release (0x635de30), memcpy
and memmove use local substitutes. Sizes, live allocations and copy
overlap for memcpy are checked. The data structure algorithms use
the original instruction paths, including growth, sorting and tree
construction. No conclusion about allocation failure, aliasing
outside these layouts, unwinding, concrete type names, thread races,
full function coverage or general node equivalence follows.

Changing each of four immediate thresholds up and down by one changes
only the representation on the selected miss. Redirecting the value
load to the key in either tree collector preserves the return, length
and key order but corrupts all 32 output values. The trace includes
all ten counterexamples. Counts exclude the mutation runs.

## Offline replay

Use Python 3 and rustc 1.95.0 on Linux x86-64. Run from the repository
root with the pinned binary in artifacts/node/115. The generated input
lines hold I or R, count, capacity (zero selects tree), head, key,
replacement value and alternating input key/value words. Each
[observed line](observed.txt) holds the old value or a dash, S or L,
length and alternating output words in traversal order. No sorting
or normalization is applied to the output before comparing with Rust.

```bash
set -eu
WEM=research/work-items/RE-001-node115-l1map-scalar-removal/behavior
d=work/l1map-scalar-behavior
mkdir -p "$d"
(cd "$WEM" && sha256sum -c MANIFEST.sha256)
python3 "$WEM/replay.py" "$d" > "$d/trace"
cmp "$WEM/trace.txt" "$d/trace"
cmp "$WEM/observed.txt" "$d/observed"
rustc +1.95.0 -vV
rustc +1.95.0 --edition=2024 --test -Coverflow-checks=yes "$WEM/probe.rs" -o "$d/module-tests"
"$d/module-tests" --test-threads=1
for opt in 0 3;do
 rustc +1.95.0 --edition=2024 --target x86_64-unknown-linux-gnu -Coverflow-checks=yes -Copt-level="$opt" "$WEM/probe.rs" -o "$d/rust-$opt"
 "$d/rust-$opt" <"$d/input" >"$d/actual-$opt"
 cmp "$d/observed" "$d/actual-$opt"
 printf 'opt %s ' "$opt";sha256sum < "$d/actual-$opt"
done
cargo +1.95.0 build --locked --offline --manifest-path src/node115-base/Cargo.toml --lib
lib=src/node115-base/target/debug
rustc +1.95.0 --edition=2024 --cfg integrated -L "dependency=$lib/deps" --extern "node115_base=$lib/libnode115_base.rlib" "$WEM/probe.rs" -o "$d/linked"
"$d/linked" < "$d/input" > "$d/actual-linked"
cmp "$d/observed" "$d/actual-linked"
printf 'linked ';sha256sum < "$d/actual-linked"
cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml --lib l1_map::
python3 tests/test_l1map_scalar_behavior_115.py
```

[Offline output](offline.log) retains the compiler version, test
results and output digests from the standalone and linked probes.
The existing library and its dependency graph are unchanged.
